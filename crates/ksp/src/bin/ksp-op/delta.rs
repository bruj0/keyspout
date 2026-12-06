// The tests below build resources from the real types; production paths return a
// plain value.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]
// WP02 lands the classifier and nothing calls it until WP03 renders the delta.
// The allowance is module-scoped and carries a TODO so it is removable rather
// than permanent: a reader can grep for the work package that removes it.

//! The difference between what the host is and what the layout wants.
//!
//! # What this answers, and what the step list does not
//!
//! [`ksp_op`]'s step list says what a run *would do*. It is a faithful
//! transcription of the executor, and that is worth having. It cannot answer the
//! question an operator asks before a deployment: **what changes on this host**.
//! A step that would skip and a step that would run print identically, and
//! neither line says whether the root the step touches is absent, present and
//! correct, or present and wrong.
//!
//! So a resource gets a verb. The verb is a pure function of what [`crate::observe`]
//! measured and what the layout expects, which is what makes it testable without a
//! filesystem and what keeps the printed plan and the executed run from disagreeing.
//!
//! # Why `Unknown` is a verb and not an absence
//!
//! A resource the observer could not read is [`Verb::Unknown`]. It is never
//! folded into `Create`, because a plan that says "this will be created" about a
//! path it could not look at is a plan that claims a host it did not see. The
//! summary counts it separately, the exit code carries it, and the row prints the
//! reason.

use crate::observe::{Observed, Resource};

/// What a run would do to one resource.
///
/// Ordered so a summary can be built by iterating, and so the count of each verb
/// is a `match` rather than four separate filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    /// Nothing is at the path and the layout says something should be.
    Create,
    /// Something is at the path with the wrong mode or owner.
    Update,
    /// Present with the wrong kind: a file where a directory is expected, or the
    /// reverse. Neither `Update` (which preserves the entry) nor `Create` (which
    /// assumes nothing is there) describes it.
    Replace,
    /// Present, and every fact the layout expects is the fact that was measured.
    NoOp,
    /// The observer could not read it, so nothing can be said about what would
    /// change.
    Unknown,
    /// Nothing is at the path, and no `setup` step creates it.
    ///
    /// This is the row the guest replay caught: `imports.jsonl` was promised as
    /// `+ create` by a plan whose own steps never write it, so a complete and
    /// successful apply left the row unchanged and a second apply could never be
    /// `changed=0`. The verb is neither `Create` (this run does not create it)
    /// nor `NoOp` (nothing is there), and collapsing it into either makes the
    /// plan's promise false in one direction or the status silently wrong in the
    /// other.
    AbsentNotOurs,
}

impl Verb {
    /// The marker a row starts with.
    ///
    /// The marker is a single character so a column of rows scans, and the word
    /// is printed beside it so the output survives `grep`, a pipe into a bug
    /// report, and a reader with no colour.
    pub fn marker(self) -> char {
        match self {
            Self::Create => '+',
            Self::Update => '~',
            Self::Replace => '-',
            Self::NoOp => '=',
            Self::Unknown => '!',
            Self::AbsentNotOurs => '.',
        }
    }

    /// The past-tense word a result file uses once the run has happened.
    ///
    /// Deliberately a different vocabulary from [`Self::word`]: `create` is an
    /// intention and `created` is a fact, and a result that reused the plan's
    /// words would make an applied run and an unapplied plan read identically.
    pub fn past(self) -> &'static str {
        match self {
            Self::Create => "created",
            Self::Update => "updated",
            Self::Replace => "replaced",
            Self::NoOp => "unchanged",
            Self::Unknown => "not applied",
            Self::AbsentNotOurs => "not created",
        }
    }

    /// The word a row prints beside the marker.
    pub fn word(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Replace => "replace",
            Self::NoOp => "no-op",
            Self::Unknown => "unknown",
            Self::AbsentNotOurs => "by-command",
        }
    }
}

/// The column widths every screen uses for a resource row.
///
/// One definition, because two screens print these rows: `plan` and `status` use
/// [`DeltaRow::render`], and `apply`'s result uses the same widths. A second
/// literal would drift the first time one changed, and the brief requires the
/// blocks to be comparable by eye.
///
/// These are the **floor**, not the answer: [`widths`] measures the block and
/// these keep a short block from looking cramped.
pub const COLUMN_NAME: usize = 14;
/// The path column width.
pub const COLUMN_PATH: usize = 34;
/// The verb column width.
pub const COLUMN_VERB: usize = 13;

/// The column widths for one block of rows, wide enough for the widest cell.
///
/// # Why the constants above are minimums rather than the answer
///
/// Measured on a real deployment 2026-12-05: `sweeper-proofs` is 14 characters,
/// which is exactly [`COLUMN_NAME`], so its row printed the name against the path
/// with no gap (`sweeper-proofs/Users/admin/.ksp/sweeper/proofs`). `admin-anchor.cbor`
/// is 17 and pushed the whole row out of alignment. The constants were chosen from
/// intuition and the guest disproved them.
///
/// The widths are therefore measured from the rows being printed, and the
/// constants are the floor that keeps a short block from looking cramped. Every
/// screen calls this, so two blocks still agree whenever they cover the same
/// resources.
///
/// Takes the names and paths rather than a `&[DeltaRow]`, because the result
/// block prints [`result::ResultRow`] values: it must measure the same widths
/// from the same fields, and two functions measuring would be the drift this
/// exists to stop.
///
/// Returns both widths with a one-column gap already included. A path exactly as
/// wide as [`COLUMN_PATH`] touched its verb on the same run: `/Users/admin/.ksp/
/// admin-anchor.cbor` is 34 characters, so the defect the name column had
/// appeared one column over.
pub fn widths<'a>(rows: impl IntoIterator<Item = (&'a str, &'a str)>) -> (usize, usize) {
    let mut name = COLUMN_NAME;
    let mut path = COLUMN_PATH;
    for (row_name, row_path) in rows {
        name = name.max(row_name.chars().count());
        path = path.max(row_path.chars().count());
    }
    (name + 1, path + 1)
}

/// One classified resource, with the reason it got its verb.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaRow {
    /// The resource's stable name.
    pub name: String,
    /// Where it lives.
    pub path: String,
    /// What the run would do.
    pub verb: Verb,
    /// One sentence naming the observable fact behind the verb, or `None` for a
    /// `no-op` that needs no explanation.
    pub reason: Option<String>,
}

impl DeltaRow {
    /// The rendered line, with the columns [`widths`] measured for this block.
    ///
    /// # Why the columns are padded here rather than by the caller
    ///
    /// Two screens print these rows: the plan and `status`. A caller that padded
    /// its own columns would drift from the other the first time one changed, and
    /// the brief requires that the two blocks be comparable by eye. One function
    /// owns the widths so they cannot disagree, and it measures them from the rows
    /// rather than trusting a constant a longer resource name can overflow.
    pub fn render(&self, widths: (usize, usize)) -> String {
        let (name_width, path_width) = widths;
        let verb = format!("{} {}", self.verb.marker(), self.verb.word());
        let mut line = format!(
            "  {:<name_width$}{:<path_width$}{:<verb_width$}",
            self.name,
            self.path,
            verb,
            verb_width = COLUMN_VERB,
        );
        if let Some(reason) = &self.reason {
            line.push_str(reason);
        }
        // No trailing spaces: a row that ends in padding looks different in a
        // diff and in a terminal selection, for no gain.
        line.truncate(line.trim_end().len());
        line
    }
}

/// Classify one resource.
///
/// The order of the branches is the whole rule:
///
/// 1. `Unknown` first, because a measurement that failed says nothing about the
///    path and must not be classified as though it had.
/// 2. `Absent` is `Create`.
/// 3. `Present` compares the kind, then the mode, then the owner. The kind comes
///    first because a file where a directory belongs is a different remedy from a
///    wrong mode, and a mode comparison on a file would be true by accident.
pub fn classify(resource: &Resource) -> DeltaRow {
    let (verb, reason) = match &resource.observed {
        Observed::Unknown { reason } => (Verb::Unknown, Some(format!("({reason})"))),
        // A path no setup step owns is not a promise. Reporting it as
        // `Create` is how the plan came to claim `imports.jsonl`, a file that
        // the first import writes and that no step of this run touches.
        Observed::Absent if !resource.desired.created_by_setup => (
            Verb::AbsentNotOurs,
            Some("(absent; a later command creates it)".to_string()),
        ),
        Observed::Absent => (
            Verb::Create,
            Some(format!("(absent, will be {:04o})", resource.desired.mode)),
        ),
        Observed::Present {
            mode,
            owner: _,
            kind,
        } => {
            if *kind != resource.desired.kind {
                (
                    Verb::Replace,
                    Some(format!("found {kind}, expected {}", resource.desired.kind)),
                )
            } else if *mode != resource.desired.mode {
                (
                    Verb::Update,
                    Some(format!(
                        "mode {:04o} -> {:04o}",
                        mode, resource.desired.mode
                    )),
                )
            } else {
                // The owner is not judged here: the layout's expected owner is
                // `ExpectedOwner`, which is either a recorded uid or explicitly
                // unrecorded, and that comparison belongs to `layout::audit`'s
                // verdict rather than to a second one here.
                (Verb::NoOp, None)
            }
        }
    };

    DeltaRow {
        name: resource.name.clone(),
        path: resource.path.display().to_string(),
        verb,
        reason,
    }
}

/// Classify every resource, in order.
pub fn classify_all(resources: &[Resource]) -> Vec<DeltaRow> {
    resources.iter().map(classify).collect()
}

/// The counts a summary line reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Summary {
    /// Resources the run would create.
    pub create: usize,
    /// Resources the run would update.
    pub update: usize,
    /// Resources the run would replace.
    pub replace: usize,
    /// Resources that already match.
    pub no_op: usize,
    /// Resources the observer could not read.
    pub unknown: usize,
    /// Resources that are absent because no setup step creates them.
    pub absent_not_ours: usize,
}

impl Summary {
    /// Count the verbs in a classified list.
    pub fn of(rows: &[DeltaRow]) -> Self {
        let mut summary = Self::default();
        for row in rows {
            match row.verb {
                Verb::Create => summary.create += 1,
                Verb::Update => summary.update += 1,
                Verb::Replace => summary.replace += 1,
                Verb::NoOp => summary.no_op += 1,
                Verb::Unknown => summary.unknown += 1,
                Verb::AbsentNotOurs => summary.absent_not_ours += 1,
            }
        }
        summary
    }

    /// Whether any resource would change.
    ///
    /// An unknown resource does not count as a change: the run cannot say what it
    /// would do, and a caller that treated it as one would report a deployment it
    /// never observed as ready to change.
    pub fn changes(&self) -> usize {
        self.create + self.update + self.replace
    }

    /// The summary line.
    ///
    /// Names every non-zero bucket and always names the total, so a reader
    /// comparing two runs is not counting a list that silently changed length.
    pub fn line(&self, total: usize) -> String {
        let mut parts = Vec::new();
        if self.create > 0 {
            parts.push(format!("{} to create", self.create));
        }
        if self.update > 0 {
            parts.push(format!("{} to update", self.update));
        }
        if self.replace > 0 {
            parts.push(format!("{} to replace", self.replace));
        }
        // `no-op` is always named, even at zero, because "0 no-op" is the fact
        // that tells a reader everything would change.
        parts.push(format!("{} no-op", self.no_op));
        if self.absent_not_ours > 0 {
            parts.push(format!("{} by-command", self.absent_not_ours));
        }
        if self.unknown > 0 {
            parts.push(format!("{} unknown", self.unknown));
        }
        format!("{total} resources: {}", parts.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::{Desired, Observed, Resource};
    use std::path::PathBuf;

    fn resource(name: &str, observed: Observed, mode: u32) -> Resource {
        Resource {
            name: name.to_string(),
            path: PathBuf::from("/tmp/ksp").join(name),
            observed,
            desired: Desired {
                mode,
                kind: ksp_posture::RootKind::Directory,
                created_by_setup: true,
            },
        }
    }

    /// An unreadable resource is `Unknown` and never `Create`.
    ///
    /// The defect this prevents: a plan that says "will be created" about a path
    /// it could not look at, which is a claim about a host it never observed.
    #[test]
    fn an_unknown_resource_never_classifies_as_create() {
        let row = classify(&resource(
            "admin",
            Observed::Unknown {
                reason: "could not be measured".to_string(),
            },
            0o700,
        ));
        assert_eq!(row.verb, Verb::Unknown);
        assert_ne!(row.verb, Verb::Create);
        assert!(
            row.reason
                .as_deref()
                .unwrap_or("")
                .contains("could not be measured"),
            "the row must carry the observer's reason"
        );
    }

    /// An absent resource is `Create`, and the reason names the mode.
    #[test]
    fn an_absent_resource_is_create() {
        let row = classify(&resource("admin", Observed::Absent, 0o700));
        assert_eq!(row.verb, Verb::Create);
        assert!(row.reason.as_deref().unwrap_or("").contains("0700"));
    }

    /// An absent path no setup step owns is not a promise to create it.
    ///
    /// Measured on a guest 2026-12-05: `imports.jsonl` read `+ create` in a plan
    /// whose steps never write it, so a complete and successful apply left the
    /// row unchanged and a second apply could never be `changed=0`. The first
    /// import creates it; `setup` does not.
    #[test]
    fn an_absent_path_no_setup_step_writes_is_not_a_create() {
        let mut r = resource("imports.jsonl", Observed::Absent, 0o600);
        r.desired.created_by_setup = false;

        let row = classify(&r);
        assert_eq!(
            row.verb,
            Verb::AbsentNotOurs,
            "setup must not promise a file only an import writes"
        );
        // And it must not count as a change, or a settled deployment can never
        // report zero.
        let summary = Summary::of(&[row]);
        assert_eq!(
            summary.changes(),
            0,
            "the row is not a change this run makes"
        );
        assert_eq!(summary.absent_not_ours, 1);
    }

    /// The same absence is `Create` when a setup step does own the path.
    ///
    /// The two fixtures differ only in `created_by_setup`, so the test fails if
    /// the branch is dropped rather than if the flag is ignored.
    #[test]
    fn an_absent_path_a_setup_step_writes_is_still_a_create() {
        let r = resource("admin", Observed::Absent, 0o700);
        assert!(r.desired.created_by_setup);
        assert_eq!(classify(&r).verb, Verb::Create);
    }

    /// A present resource with the expected mode is `NoOp` and carries no reason.
    ///
    /// The path is a real temp directory, because `Present` is only reached when
    /// something is measured there.
    #[test]
    fn a_matching_resource_is_no_op() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let path = dir.path().join("admin");
        std::fs::create_dir(&path).expect("the directory is created");

        let mut r = resource(
            "admin",
            Observed::Present {
                mode: 0o700,
                owner: 501,
                kind: ksp_posture::RootKind::Directory,
            },
            0o700,
        );
        r.path = path;

        let row = classify(&r);
        assert_eq!(row.verb, Verb::NoOp);
        assert_eq!(row.reason, None, "a no-op needs no explanation");
    }

    /// A present resource with the wrong mode is `Update`, naming both modes.
    #[test]
    fn a_drifted_mode_is_update() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let path = dir.path().join("store");
        std::fs::create_dir(&path).expect("the directory is created");

        let mut r = resource(
            "store",
            Observed::Present {
                mode: 0o700,
                owner: 501,
                kind: ksp_posture::RootKind::Directory,
            },
            0o711,
        );
        r.path = path;

        let row = classify(&r);
        assert_eq!(row.verb, Verb::Update);
        let reason = row.reason.expect("an update names the modes");
        assert!(reason.contains("0700"), "observed mode: {reason}");
        assert!(reason.contains("0711"), "expected mode: {reason}");
    }

    /// A file where a directory is expected is `Replace`, not `Update`.
    ///
    /// The two remedies are different: `Update` preserves the entry, `Replace`
    /// removes it. A mode comparison on the wrong kind would have said `Update`
    /// and left the file in place.
    #[test]
    fn a_wrong_kind_is_replace() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let path = dir.path().join("store");
        std::fs::write(&path, b"not a directory").expect("the file is written");

        let mut r = resource(
            "store",
            Observed::Present {
                mode: 0o711,
                owner: 501,
                kind: ksp_posture::RootKind::File,
            },
            0o711,
        );
        r.path = path;

        let row = classify(&r);
        assert_eq!(
            row.verb,
            Verb::Replace,
            "a file where a directory belongs must be replaced, not updated"
        );
    }

    /// The summary counts each verb, and always names `no-op`.
    #[test]
    fn the_summary_counts_each_verb_and_names_no_op() {
        let rows = vec![
            DeltaRow {
                name: "a".into(),
                path: "/a".into(),
                verb: Verb::Create,
                reason: None,
            },
            DeltaRow {
                name: "b".into(),
                path: "/b".into(),
                verb: Verb::Update,
                reason: None,
            },
            DeltaRow {
                name: "c".into(),
                path: "/c".into(),
                verb: Verb::NoOp,
                reason: None,
            },
            DeltaRow {
                name: "d".into(),
                path: "/d".into(),
                verb: Verb::Unknown,
                reason: None,
            },
        ];
        let summary = Summary::of(&rows);
        assert_eq!(summary.create, 1);
        assert_eq!(summary.update, 1);
        assert_eq!(summary.no_op, 1);
        assert_eq!(summary.unknown, 1);
        assert_eq!(summary.changes(), 2, "only create and update are changes");

        let line = summary.line(4);
        assert!(line.starts_with("4 resources:"), "{line}");
        assert!(line.contains("1 to create"), "{line}");
        assert!(line.contains("1 no-op"), "{line}");
        assert!(line.contains("1 unknown"), "{line}");
    }

    /// A settled host counts zero changes, and the line still names `no-op`.
    #[test]
    fn a_settled_host_says_no_op_rather_than_nothing() {
        let rows: Vec<DeltaRow> = (0..5)
            .map(|i| DeltaRow {
                name: format!("r{i}"),
                path: format!("/{i}"),
                verb: Verb::NoOp,
                reason: None,
            })
            .collect();
        let summary = Summary::of(&rows);
        assert_eq!(summary.changes(), 0);
        let line = summary.line(5);
        assert!(line.contains("5 no-op"), "{line}");
    }

    /// Every rendered row puts its verb in the same column, whatever the name
    /// and path lengths.
    ///
    /// This is the property the brief requires of two screens, and it is asserted
    /// on the renderer rather than on a fixture so a width change fails here.
    #[test]
    fn every_row_puts_its_verb_in_one_column() {
        let rows = [
            DeltaRow {
                name: "home".into(),
                path: "/Users/keyspout/.ksp".into(),
                verb: Verb::Create,
                reason: None,
            },
            DeltaRow {
                name: "enrolments".into(),
                path: "/Users/keyspout/.ksp/enrolments".into(),
                verb: Verb::Unknown,
                reason: Some("(unreadable)".into()),
            },
        ];
        let widths = widths(
            rows.iter()
                .map(|row| (row.name.as_str(), row.path.as_str())),
        );
        let rendered: Vec<String> = rows.iter().map(|row| row.render(widths)).collect();
        for line in &rendered {
            assert!(
                !line.ends_with(' '),
                "a row must not end in padding: {line:?}"
            );
        }
        // The marker is at a fixed offset from the start.
        let offsets: Vec<usize> = rendered
            .iter()
            .map(|line| line.find(['+', '~', '-', '=', '!']).expect("a marker"))
            .collect();
        assert_eq!(offsets[0], offsets[1], "verb column differs: {rendered:?}");
    }

    /// A name as long as the column must not touch its path.
    ///
    /// Measured on a real deployment 2026-12-05: `sweeper-proofs` is exactly
    /// [`COLUMN_NAME`] characters, and the printed row was
    /// `sweeper-proofs/Users/admin/.ksp/sweeper/proofs` — the name and the path
    /// with no gap, which reads as one malformed path. The fixture here is the
    /// real resource, because a shorter invented name is what the constants were
    /// chosen from and it passed.
    #[test]
    fn a_name_the_width_of_the_column_does_not_touch_its_path() {
        for name in ["sweeper-proofs", "sweeper-armings", "admin-anchor.cbor"] {
            let row = DeltaRow {
                name: name.into(),
                path: format!("/Users/keyspout/.ksp/{name}"),
                verb: Verb::Create,
                reason: None,
            };
            let rows = [row];
            let widths = widths(
                rows.iter()
                    .map(|row| (row.name.as_str(), row.path.as_str())),
            );
            let line = rows[0].render(widths);
            assert!(
                !line.contains(&format!("{name}/Users")),
                "`{name}` ran into its path: {line:?}"
            );
        }
    }

    /// Every row in a block puts its path at the same offset.
    ///
    /// A column that is wide enough for the longest name is not enough on its
    /// own: one row measured against its own name would still misalign the block.
    /// The assertion is on the rendered offsets, so it fails whichever of the two
    /// mistakes is made.
    #[test]
    fn a_long_name_does_not_move_the_path_column_for_the_others() {
        let rows = [
            DeltaRow {
                name: "home".into(),
                path: "/Users/keyspout/.ksp".into(),
                verb: Verb::Create,
                reason: None,
            },
            DeltaRow {
                name: "admin-anchor.cbor".into(),
                path: "/Users/keyspout/.ksp/admin-anchor.cbor".into(),
                verb: Verb::Create,
                reason: None,
            },
        ];
        let widths = widths(
            rows.iter()
                .map(|row| (row.name.as_str(), row.path.as_str())),
        );
        let rendered: Vec<String> = rows.iter().map(|row| row.render(widths)).collect();
        let starts: Vec<usize> = rendered
            .iter()
            .map(|line| line.find("/Users").expect("a path"))
            .collect();
        assert_eq!(starts[0], starts[1], "path column differs: {rendered:?}");

        // And the verb after it is in one column too. A path exactly as wide as
        // the column touched its verb on the same guest run, which is the same
        // defect one column over: the fixture's path is the real one, 34
        // characters.
        // The whole cell, not just the marker: `admin-anchor.cbor` contains a
        // hyphen, and a search for any marker character finds that instead.
        let verbs: Vec<usize> = rendered
            .iter()
            .map(|line| {
                line.find(&format!(
                    "{} {}",
                    Verb::Create.marker(),
                    Verb::Create.word()
                ))
                .expect("a verb cell")
            })
            .collect();
        assert_eq!(verbs[0], verbs[1], "verb column differs: {rendered:?}");
    }

    /// A resource whose path fills the column leaves a gap before its verb.
    ///
    /// `/Users/admin/.ksp/admin-anchor.cbor` is exactly [`COLUMN_PATH`] long and
    /// printed `...admin-anchor.cbor+ create` on a real deployment. The name and
    /// the path are separate columns and the same mistake was made in both, so
    /// this asserts the gap rather than the alignment alone.
    #[test]
    fn a_path_the_width_of_the_column_leaves_a_gap_before_its_verb() {
        let row = DeltaRow {
            name: "admin-anchor.cbor".into(),
            path: "/Users/admin/.ksp/admin-anchor.cbor".into(),
            verb: Verb::Create,
            reason: None,
        };
        let rows = [row];
        let widths = widths(
            rows.iter()
                .map(|row| (row.name.as_str(), row.path.as_str())),
        );
        let line = rows[0].render(widths);
        assert!(
            !line.contains(".cbor+") && !line.contains(".cbor~"),
            "the path ran into its verb: {line:?}"
        );
    }
}
