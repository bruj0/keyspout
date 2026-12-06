// The tests below build fixtures from the real types; production paths return
// `Result` or a plain value.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

//! What this host looks like, as a list of named resources.
//!
//! # Why this exists
//!
//! `ksp-op setup --dry-run` prints the steps a run would take. That proves the
//! printed plan and the real run are the same sequence, and it is worth having.
//! It cannot answer the question an operator actually asks: *what will change on
//! this host*. A step that would skip and a step that would run print
//! identically, and neither line says whether the thing the step touches is
//! present, absent, or in the wrong mode.
//!
//! So observation is separated from intention. [`observe`] measures the host and
//! returns a [`Resource`] per protected root, and the plan renders the delta
//! between that and what the layout expects. `status` renders the same resources
//! with the measurement shown rather than a verb.
//!
//! # Why it wraps [`ksp::layout::audit`] rather than re-measuring
//!
//! `audit` already returns a `PermissionFinding` per root, carrying the expected
//! mode, the actual mode as `Option<u32>`, the expected owner, the actual owner
//! and a [`Verdict`]. Re-measuring here would be a second answer to a question
//! the library has already answered, and this repository has paid for that shape
//! before: a value re-read from its source disagreed with the one already
//! resolved, and the wrong one reached the disk.
//!
//! # What "unknown" means, and why it is not "absent"
//!
//! `actual_mode` is `None` when the path could not be read, which is a different
//! fact from the path not existing. A resource whose measurement failed is
//! [`Observed::Unknown`], never [`Observed::Absent`]: reporting "nothing here" for
//! "I could not look" is the error that makes a plan look complete when it is
//! not.

use std::path::PathBuf;

use ksp::layout::RootSpec;
use ksp_posture::{PermissionFinding, Verdict};

/// One thing the deployment owns, with what was measured and what is wanted.
///
/// `name` is the stable identifier a reader matches on, and it never changes
/// with the host: a plan whose row names changed between runs could not be
/// compared to the one before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    /// The stable name: `home`, `admin`, `store`, and so on.
    ///
    /// Owned rather than `&'static str`: the name is derived from a path at run
    /// time, and a `Box::leak` to satisfy the lifetime would leak one allocation
    /// per resource on every invocation.
    pub name: String,
    /// Where it lives.
    pub path: PathBuf,
    /// What was measured.
    pub observed: Observed,
    /// What the layout expects.
    pub desired: Desired,
}

/// What a resource measured to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observed {
    /// Present, with the mode, owner and entry kind that were read.
    ///
    /// The kind is recorded here rather than read again by the classifier: a
    /// second `stat` is a second answer, and the one taken during the
    /// observation is the one the row describes.
    Present {
        mode: u32,
        owner: u32,
        kind: ksp_posture::RootKind,
    },
    /// Nothing is at the path.
    Absent,
    /// The path could not be read, so nothing is claimed about it.
    ///
    /// Carries the reason rather than a bare variant: a plan that says
    /// "unreadable" without saying why sends the operator to `ls` to find out,
    /// and the reason is already known here.
    Unknown { reason: String },
}

/// What the layout expects a resource to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desired {
    /// The mode the table creates it with.
    pub mode: u32,
    /// The kind the table expects.
    pub kind: ksp_posture::RootKind,
    /// Whether a `setup` run creates it, or only a later command does.
    ///
    /// # Why a measured row can still be nobody's job
    ///
    /// The layout table measures every root, including the ones no setup step
    /// writes. `imports.jsonl` is the case: it is absent until the first import
    /// appends to it, and an empty ledger would make "never imported"
    /// indistinguishable from "imported nothing". The table is right to measure
    /// it and `setup` is right not to create it — so the plan must not promise
    /// it. Measured on a guest 2026-12-05: after a complete, successful apply,
    /// the row still read `+ create`, and a second apply was therefore never
    /// `changed=0`.
    pub created_by_setup: bool,
}

/// The stable name for a root, derived from its place in the layout.
///
/// # Why this is not an index into the table
///
/// A position in `layout::table` is an implementation detail: inserting a root
/// would rename every row after it, and a plan saved before the insert would
/// then be compared against different names. The name is derived from the path's
/// place under the deployment home, which changes only when the layout itself
/// moves.
fn name_of(root: &std::path::Path, home: &std::path::Path) -> String {
    match root.strip_prefix(home) {
        Ok(relative) if relative.as_os_str().is_empty() => "home".to_string(),
        Ok(relative) => relative
            .components()
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("-"),
        // A root outside the home is a configured store. It keeps its own name
        // rather than borrowing one it does not have.
        Err(_) => "store".to_string(),
    }
}

/// Map one measurement to an observation.
///
/// # The order of the branches
///
/// `actual_mode` and `actual_owner` are `None` for **both** "absent" and
/// "unreadable", and `Verdict::Missing` is what separates them. Testing the
/// verdict first is what keeps the two apart: a check on `actual_mode` alone
/// would report a permission failure as an empty directory, which is the defect
/// this module exists to avoid.
fn observation_of(finding: &PermissionFinding) -> Observed {
    match finding.verdict {
        Verdict::Missing => Observed::Absent,
        Verdict::Match | Verdict::Narrowed | Verdict::Drift => {
            match (finding.actual_mode, finding.actual_owner) {
                (Some(mode), Some(owner)) => Observed::Present {
                    mode,
                    owner,
                    kind: measured_kind(&finding.path).unwrap_or(finding.expected_kind),
                },
                _ => Observed::Unknown {
                    reason: finding.describe(),
                },
            }
        }
    }
}

/// The entry kind actually at a path.
///
/// `PermissionFinding` carries only the *expected* kind, so a classifier that
/// wanted the measured one would have to `stat` the path itself — a second
/// measurement, made later, of a fact that may have changed in between. One
/// `lstat` here, at observation time, is the honest answer to "what is there".
///
/// `None` when the path cannot be read: the caller then falls back to the
/// expected kind rather than inventing one.
fn measured_kind(path: &std::path::Path) -> Option<ksp_posture::RootKind> {
    // `symlink_metadata` rather than `metadata`: a symlink is reported as a
    // symlink, which is not a directory and not a file, so the classifier sees a
    // kind that matches neither and reports `Replace`. Following the link would
    // hide exactly the substitution this is for.
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if metadata.is_dir() {
        Some(ksp_posture::RootKind::Directory)
    } else if metadata.is_file() {
        Some(ksp_posture::RootKind::File)
    } else {
        None
    }
}

/// Measure every root the layout names, as resources.
///
/// Returns one resource per row of `layout::table`, in table order, so two runs
/// against the same deployment produce identically ordered output.
pub fn observe(home: &std::path::Path) -> Vec<Resource> {
    let table = ksp::layout::table(home);
    let findings = ksp::layout::audit(home);
    resources_from(&table, &findings, home)
}

/// The observed state, in the shape it is written to disk.
///
/// # Why this is a separate type rather than `#[derive(Serialize)]` on `Resource`
///
/// `Resource` carries `ksp_posture::RootKind`, which the posture crate does not
/// make serialisable, and adding that derive there would change a published type
/// for this binary's convenience. A view type also lets the file carry the
/// observation time, which the in-memory resource has no place for.
///
/// # What it must never contain
///
/// A path, a mode and a uid. No key material, no secret value, no token and no
/// passphrase reaches this type, because the resource it is built from is a
/// measurement of the filesystem tree and names nothing it read from inside it.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct StateDocument {
    /// The deployment home the observation was taken against.
    pub home: String,
    /// When the observation was taken, in whole seconds since the epoch.
    pub observed_at: u64,
    /// One row per resource, in table order.
    pub resources: Vec<StateRow>,
}

/// One resource as it appears in the state file.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct StateRow {
    /// The stable resource name.
    pub name: String,
    /// Where it lives.
    pub path: String,
    /// `present`, `absent` or `unknown`.
    pub observed: String,
    /// The mode read, or the expected mode when nothing was read.
    pub mode: Option<u32>,
    /// The owner read, or `None` when nothing was read.
    pub owner: Option<u32>,
    /// The entry kind read: `directory` or `file`, or `None` when nothing was read.
    pub kind: Option<String>,
    /// The mode the layout expects.
    pub expected_mode: u32,
    /// Why the measurement failed, for an `unknown` row.
    pub reason: Option<String>,
}

impl StateDocument {
    /// Build the document from resources and the moment of observation.
    pub fn new(home: &std::path::Path, observed_at: u64, resources: &[Resource]) -> Self {
        Self {
            home: home.display().to_string(),
            observed_at,
            resources: resources.iter().map(StateRow::of).collect(),
        }
    }
}

impl StateRow {
    /// The serialisable form of one resource.
    fn of(resource: &Resource) -> Self {
        let (observed, mode, owner, kind, reason) = match &resource.observed {
            Observed::Present { mode, owner, kind } => (
                "present".to_string(),
                Some(*mode),
                Some(*owner),
                Some(kind.to_string()),
                None,
            ),
            // `absent` carries the expected mode, because a reader comparing two
            // runs wants to know what it would be created at.
            Observed::Absent => ("absent".to_string(), None, None, None, None),
            Observed::Unknown { reason } => (
                "unknown".to_string(),
                None,
                None,
                None,
                Some(reason.clone()),
            ),
        };
        Self {
            name: resource.name.clone(),
            path: resource.path.display().to_string(),
            observed,
            mode,
            owner,
            kind,
            expected_mode: resource.desired.mode,
            reason,
        }
    }
}

/// The directory the setup state and results live in.
///
/// Under the deployment home rather than the invoking user's, because the admin
/// home is the one that identifies the deployment: two runs with different
/// `--admin-account` values must read different plans, not one shared file.
pub fn state_dir(home: &std::path::Path) -> PathBuf {
    home.join("setup")
}

/// Write the observation to `<home>/setup/state.json`.
///
/// # Why the parent is created rather than assumed
///
/// `plan` is the first command an operator runs on a fresh host, so the
/// `setup/` directory may not exist yet. Creating it here means the first run
/// works without a separate step, and it is the only directory this module
/// creates.
///
/// # Errors
///
/// The reason string from the failed `create_dir_all` or `write`, naming the path.
/// A plan that could not save its observation must not go on to print a delta as
/// though it had.
pub fn write_state(home: &std::path::Path, document: &StateDocument) -> Result<PathBuf, String> {
    let dir = state_dir(home);
    std::fs::create_dir_all(&dir)
        .map_err(|error| format!("could not create {}: {error}", dir.display()))?;
    let path = dir.join("state.json");
    let rendered = serde_json::to_string_pretty(document)
        .map_err(|error| format!("the observation could not be serialised: {error}"))?;
    std::fs::write(&path, rendered)
        .map_err(|error| format!("could not write {}: {error}", path.display()))?;
    Ok(path)
}

/// Build resources from a table and the findings measured against it.
///
/// Split from [`observe`] so a test can drive it with a fixture table and
/// hand-built findings, without a filesystem and without root. The production
/// path is `observe`; this is the seam that makes every branch reachable.
pub fn resources_from(
    table: &[RootSpec],
    findings: &[PermissionFinding],
    home: &std::path::Path,
) -> Vec<Resource> {
    table
        .iter()
        .enumerate()
        .map(|(index, spec)| {
            // The finding for a row is positional: `audit` maps the table one to
            // one, so index `i` of the findings is row `i` of the table. A
            // missing finding is treated as unknown rather than absent, because
            // it means the measurement did not happen.
            let observed = match findings.get(index) {
                Some(finding) => observation_of(finding),
                None => Observed::Unknown {
                    reason: format!("no measurement was taken for {}", spec.path.display()),
                },
            };
            Resource {
                // The name is derived from the path, so it survives a row being
                // inserted into the table above this one.
                name: name_of(&spec.path, home),
                path: spec.path.clone(),
                observed,
                desired: Desired {
                    mode: spec.mode,
                    kind: spec.kind,
                    // The ledger is written by an import, not by a layout step.
                    // Naming it by its file name rather than by a `RootSpec`
                    // field keeps the posture crate's published table unchanged
                    // for this binary's convenience.
                    created_by_setup: spec.path.file_name()
                        != Some(std::ffi::OsStr::new(
                            ksp::import::provenance::IMPORTS_LEDGER_FILE,
                        )),
                },
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(verdict: Verdict, mode: Option<u32>, owner: Option<u32>) -> PermissionFinding {
        PermissionFinding {
            path: PathBuf::from("/tmp/ksp"),
            expected_mode: 0o711,
            actual_mode: mode,
            expected_owner: ksp_posture::ExpectedOwner::Unrecorded,
            actual_owner: owner,
            expected_kind: ksp_posture::RootKind::Directory,
            verdict,
        }
    }

    /// A path that could not be read is `Unknown`, never `Absent`.
    ///
    /// This is the whole point of the module: "I could not look" and "nothing is
    /// there" lead to different actions, and reporting the second for the first
    /// makes a plan claim a host it did not see.
    #[test]
    fn an_unreadable_root_is_unknown_not_absent() {
        let table = vec![RootSpec {
            path: PathBuf::from("/tmp/ksp/admin"),
            mode: 0o700,
            kind: ksp_posture::RootKind::Directory,
            reason: "test",
            refusal: true,
        }];
        // Drift with no measured mode: the verdict says something is wrong, the
        // measurement failed, so neither "present" nor "absent" is true.
        let findings = vec![finding(Verdict::Drift, None, None)];

        let resources = resources_from(&table, &findings, std::path::Path::new("/tmp/ksp"));
        assert_eq!(resources.len(), 1);
        assert!(
            matches!(resources[0].observed, Observed::Unknown { .. }),
            "an unreadable root must be Unknown, got {:?}",
            resources[0].observed
        );
    }

    /// A missing root is `Absent`, and that is decided by the verdict.
    #[test]
    fn a_missing_root_is_absent() {
        let table = vec![RootSpec {
            path: PathBuf::from("/tmp/ksp/admin"),
            mode: 0o700,
            kind: ksp_posture::RootKind::Directory,
            reason: "test",
            refusal: true,
        }];
        let findings = vec![finding(Verdict::Missing, None, None)];

        let resources = resources_from(&table, &findings, std::path::Path::new("/tmp/ksp"));
        assert_eq!(resources[0].observed, Observed::Absent);
    }

    /// A measured root carries the mode and owner that were read.
    #[test]
    fn a_present_root_carries_its_mode_and_owner() {
        let table = vec![RootSpec {
            path: PathBuf::from("/tmp/ksp/admin"),
            mode: 0o700,
            kind: ksp_posture::RootKind::Directory,
            reason: "test",
            refusal: true,
        }];
        let findings = vec![finding(Verdict::Match, Some(0o700), Some(501))];

        let resources = resources_from(&table, &findings, std::path::Path::new("/tmp/ksp"));
        assert_eq!(
            resources[0].observed,
            Observed::Present {
                mode: 0o700,
                owner: 501,
                // `/tmp/ksp/admin` does not exist, so `measured_kind` returns
                // None and the observer falls back to the expected kind.
                kind: ksp_posture::RootKind::Directory,
            }
        );
        assert_eq!(resources[0].desired.mode, 0o700);
    }

    /// The name is derived from the path's place under the home, so a row
    /// inserted above it in the table does not rename it.
    #[test]
    fn a_resource_name_comes_from_its_path_not_its_position() {
        let home = std::path::Path::new("/tmp/ksp");
        assert_eq!(name_of(home, home), "home");
        assert_eq!(
            name_of(std::path::Path::new("/tmp/ksp/admin"), home),
            "admin"
        );
        assert_eq!(
            name_of(std::path::Path::new("/tmp/ksp/store/intents"), home),
            "store-intents"
        );
    }
    /// A row with no measurement is Unknown, because the measurement did not
    /// happen rather than because the path is absent.
    #[test]
    fn a_table_row_with_no_finding_is_unknown() {
        let table = vec![RootSpec {
            path: PathBuf::from("/tmp/ksp/admin"),
            mode: 0o700,
            kind: ksp_posture::RootKind::Directory,
            reason: "test",
            refusal: true,
        }];
        let resources = resources_from(&table, &[], std::path::Path::new("/tmp/ksp"));
        assert!(matches!(resources[0].observed, Observed::Unknown { .. }));
    }

    /// The state document carries no secret, as a byte scan rather than a claim.
    ///
    /// The test scans the serialised form for the shapes a leak would take: a
    /// PEM block, a key-shaped name, a bearer token. A document that names a path
    /// under the key root is fine and expected; what must not appear is the
    /// *contents* of anything.
    #[test]
    fn the_state_document_carries_no_secret() {
        let table = vec![RootSpec {
            path: PathBuf::from("/tmp/ksp/admin"),
            mode: 0o700,
            kind: ksp_posture::RootKind::Directory,
            reason: "test",
            refusal: true,
        }];
        let findings = vec![finding(Verdict::Match, Some(0o700), Some(501))];
        let resources = resources_from(&table, &findings, std::path::Path::new("/tmp/ksp"));
        let document =
            StateDocument::new(std::path::Path::new("/tmp/ksp"), 1_700_000_000, &resources);
        let rendered = serde_json::to_string(&document).expect("the document serialises");

        for forbidden in [
            "BEGIN",      // a PEM header
            "PRIVATE",    // key material
            "token=",     // a URL-shaped credential
            "passphrase", // a passphrase field
            "secret=",    // a secret value
        ] {
            assert!(
                !rendered.contains(forbidden),
                "the state document must not contain {forbidden:?}, got: {rendered}"
            );
        }
        // And the fields that must be there are.
        assert!(rendered.contains("\"observed_at\":1700000000"));
        assert!(
            rendered.contains("\"expected_mode\":448"),
            "0700 is 448 decimal, got: {rendered}"
        );
    }

    /// A row that could not be read records the reason, not a bare `unknown`.
    #[test]
    fn an_unknown_row_carries_its_reason() {
        let table = vec![RootSpec {
            path: PathBuf::from("/tmp/ksp/admin"),
            mode: 0o700,
            kind: ksp_posture::RootKind::Directory,
            reason: "test",
            refusal: true,
        }];
        let findings = vec![finding(Verdict::Drift, None, None)];
        let resources = resources_from(&table, &findings, std::path::Path::new("/tmp/ksp"));
        let row = StateRow::of(&resources[0]);

        assert_eq!(row.observed, "unknown");
        assert!(
            row.reason.is_some(),
            "an unknown row must say why it could not be measured"
        );
    }

    /// An empty home observes as absent, and the state file is written into the
    /// home's own `setup/` directory.
    ///
    /// This is the acceptance criterion for the work package: the observation
    /// runs against a real filesystem, and the file it writes is where the plan
    /// will look for it on the next run.
    #[test]
    fn an_empty_home_observes_as_absent_and_writes_its_state() {
        let temp = tempfile::tempdir().expect("a temp dir");
        let home = temp.path().join("ksp");

        let resources = observe(&home);
        assert!(
            !resources.is_empty(),
            "the layout table names at least one root"
        );
        // Nothing exists under a home that was never created, so every row is
        // absent. A row cannot be `present` here, and must not be `unknown`
        // either: the parent does not exist, so there is nothing to fail to read.
        for resource in &resources {
            assert_eq!(
                resource.observed,
                Observed::Absent,
                "{} should be absent on an empty home",
                resource.name
            );
        }

        let document = StateDocument::new(&home, 1_700_000_000, &resources);
        let path = write_state(&home, &document).expect("the state file is written");
        assert_eq!(path, home.join("setup").join("state.json"));
        assert!(path.is_file(), "state.json exists after the write");

        // And what was written reads back as the same document.
        let read_back = std::fs::read_to_string(&path).expect("the file is readable");
        let parsed: StateDocument =
            serde_json::from_str(&read_back).expect("the file parses as a state document");
        assert_eq!(parsed, document);
    }
}
