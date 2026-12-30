//! Source checks that keep OS-specific commands inside the platform adapter
//! and keep the retired role vocabulary out of the product.

use std::fs;
use std::path::{Path, PathBuf};

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read source dir") {
        let entry = entry.expect("source entry");
        let path = entry.path();
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn source_files(root: &str, skip: &[&str]) -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(root);
    let mut files = Vec::new();
    collect(&dir, &mut files);
    files.retain(|path| {
        let rel = path.to_string_lossy();
        !skip.iter().any(|s| rel.contains(s))
    });
    files
}

#[test]
fn no_os_specific_command_lives_outside_the_platform_adapter() {
    // Needles are assembled so this test's own source never matches if it is
    // ever moved into a scanned directory.
    let needles = [
        ["cfg(target_os = ", "\"macos\")"].concat(),
        ["/usr/bin/", "dscl"].concat(),
        ["/bin/", "ls"].concat(),
        ["/usr/bin/", "su"].concat(),
        ["/usr/bin/", "sudo"].concat(),
        ["/bin/", "launchctl"].concat(),
        ["Command::new(\"", "open\")"].concat(),
        ["/Library/", "LaunchAgents"].concat(),
    ];
    let mut offenders = Vec::new();
    for path in source_files("src", &["/src/platform/"]) {
        let text = fs::read_to_string(&path).unwrap();
        for needle in &needles {
            if text.contains(needle) {
                offenders.push(format!("{} contains {needle}", path.display()));
            }
        }
    }
    assert!(offenders.is_empty(), "{offenders:#?}");
}

#[test]
fn the_store_acl_probe_lives_only_in_its_platform_module() {
    let needles = [
        ["cfg(target_os = ", "\"macos\")"].concat(),
        ["/bin/", "ls"].concat(),
        ["/usr/bin/", "dscl"].concat(),
    ];
    let mut offenders = Vec::new();
    for path in source_files("../keyspout-store/src", &["/src/platform.rs"]) {
        let text = fs::read_to_string(&path).unwrap();
        for needle in &needles {
            if text.contains(needle) {
                offenders.push(format!("{} contains {needle}", path.display()));
            }
        }
    }
    assert!(offenders.is_empty(), "{offenders:#?}");
}

#[test]
fn the_retired_role_vocabulary_is_gone_from_product_sources() {
    // Production source only: unit tests may name the retired labels to prove
    // they are absent.
    let mut offenders = Vec::new();
    for path in source_files("src", &["/src/platform/"]) {
        let text = fs::read_to_string(&path).unwrap();
        let production = text.split("#[cfg(test)]").next().unwrap_or(&text);
        for needle in [
            "ordinary",
            "administrator",
            "operator user",
            "keyspout user",
        ] {
            if production.to_ascii_lowercase().contains(needle) {
                offenders.push(format!("{} contains {needle}", path.display()));
            }
        }
    }
    assert!(offenders.is_empty(), "{offenders:#?}");
}
