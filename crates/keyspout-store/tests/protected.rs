//! Protected store contract tests using synthetic filesystem fixtures.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use keyspout_store::{Schedule, Store, SweepProof, write_private};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_root(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("ksp-store-test-{}-{label}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn protected_store(label: &str) -> (PathBuf, Store) {
    let parent = temp_root(label);
    let root = parent.join("store");
    let uid = current_uid();
    let store = Store::protected_at(&root, uid, uid);
    store.ensure().unwrap();
    (parent, store)
}

fn write_bytes(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn protected_tree_accepts_root_0711_marker_0644_and_private_secret_data() {
    let (parent, store) = protected_store("tree");
    write_bytes(&store.root().join("vault.json"), b"{}");
    store.validate_protected_tree().unwrap();
    assert_eq!(
        fs::symlink_metadata(store.root()).unwrap().mode() & 0o777,
        0o711,
        "the protected root is 0711 so the Operator can reach the marker"
    );

    fs::set_permissions(store.root(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(store.validate_protected_tree().is_err());
    fs::set_permissions(store.root(), fs::Permissions::from_mode(0o711)).unwrap();
    store.validate_protected_tree().unwrap();

    let marker = store.root().join("protected.json");
    write_bytes(&marker, b"{}");
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o644)).unwrap();
    store.validate_protected_tree().unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o664)).unwrap();
    assert!(store.validate_protected_tree().is_err());
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(store.validate_protected_tree().is_err());
    fs::remove_file(&marker).unwrap();

    let secret_file = store.root().join("vault.json");
    fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store.validate_protected_tree().is_err());
    fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o600)).unwrap();
    store.validate_protected_tree().unwrap();

    let link = store.root().join("linked");
    symlink(&secret_file, &link).unwrap();
    assert!(store.validate_protected_tree().is_err());
    fs::remove_file(&link).unwrap();
    store.validate_protected_tree().unwrap();

    fs::remove_dir_all(&parent).unwrap();
}

#[test]
fn ensure_refuses_to_repair_an_existing_wide_protected_directory() {
    let (parent, store) = protected_store("ensure");
    let agents = store.root().join("agents");
    fs::set_permissions(&agents, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(store.ensure().is_err());
    assert_eq!(
        fs::symlink_metadata(&agents).unwrap().mode() & 0o777,
        0o755,
        "ensure must not silently repair an unsafe protected directory"
    );
    fs::remove_dir_all(&parent).unwrap();
}

#[test]
fn lock_is_private_and_removed_when_dropped() {
    let (parent, store) = protected_store("lock");
    let lock_path = store.root().join(".lock");
    {
        let _guard = store.lock().unwrap();
        let meta = fs::symlink_metadata(&lock_path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        store.validate_protected_tree().unwrap();
    }
    assert!(!lock_path.exists());
    fs::remove_dir_all(&parent).unwrap();
}

#[test]
fn private_write_uses_temporary_file_fsync_and_cleans_failed_rename() {
    let (parent, _store) = protected_store("write");
    let target = parent.join("target");
    write_private(&target, b"first").unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"first");
    assert_eq!(fs::symlink_metadata(&target).unwrap().mode() & 0o777, 0o600);
    write_private(&target, b"second").unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"second");

    // A target that cannot be replaced by rename must leave the old file
    // intact and remove the temporary sibling.
    let directory_target = parent.join("directory-target");
    fs::create_dir(&directory_target).unwrap();
    let before: Vec<_> = fs::read_dir(&parent)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(write_private(&directory_target, b"x").is_err());
    let after: Vec<_> = fs::read_dir(&parent)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(before.len(), after.len());
    assert!(
        fs::read_dir(&parent).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".tmp."))
    );
    fs::remove_dir_all(&parent).unwrap();
}

#[test]
fn admitted_interval_enforces_exact_boundaries_and_proof_shape() {
    let parent = temp_root("admission");
    let store = Store::at(parent.join("personal"));
    store.ensure().unwrap();
    let schedule = Schedule {
        interval_secs: 3600,
        command: "ksp sweep".into(),
    };
    store.write_schedule(&schedule).unwrap();
    assert!(store.admitted_interval(10_000).is_err(), "no proof");

    let proof = SweepProof {
        interval_secs: 3600,
        ran_at: 10_000,
        removed: Vec::new(),
    };
    store.write_proof(&proof).unwrap();
    assert_eq!(
        store.admitted_interval(2 * 3_600 + 10_000 - 1).unwrap(),
        3600
    );
    assert!(store.admitted_interval(2 * 3_600 + 10_000).is_err());
    assert!(store.admitted_interval(2 * 3_600 + 10_000 + 1).is_err());

    let future = SweepProof {
        interval_secs: 3600,
        ran_at: 20_000,
        removed: Vec::new(),
    };
    store.write_proof(&future).unwrap();
    assert!(store.admitted_interval(19_999).is_err());

    let mismatch = SweepProof {
        interval_secs: 1800,
        ran_at: 10_000,
        removed: Vec::new(),
    };
    store.write_proof(&mismatch).unwrap();
    assert!(store.admitted_interval(10_001).is_err());
    fs::remove_dir_all(&parent).unwrap();
}

#[test]
fn clear_proof_invalidates_admission_until_a_new_proof_is_written() {
    let parent = temp_root("clear-proof");
    let store = Store::at(parent.join("personal"));
    store.ensure().unwrap();
    store
        .write_schedule(&Schedule {
            interval_secs: 3600,
            command: "ksp sweep".into(),
        })
        .unwrap();
    store
        .write_proof(&SweepProof {
            interval_secs: 3600,
            ran_at: 1000,
            removed: Vec::new(),
        })
        .unwrap();
    assert!(store.admitted_interval(1001).is_ok());
    store.clear_proof().unwrap();
    assert!(store.admitted_interval(1001).is_err());
    fs::remove_dir_all(&parent).unwrap();
}
