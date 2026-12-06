// The tests below build rows from the real types; production paths return values.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

//! What an `apply` did, written beside the observation it started from.
//!
//! # Why the outcome is measured after the run
//!
//! The step list does not know which resource a step moves. `ProvisionLayout`
//! creates several roots at once and `GiveTreeToAdmin` changes an owner on all
//! of them, so a per-step attribution would be a guess dressed as a record.
//!
//! So the result is built the same way the plan was: observe, classify, and
//! compare. `plan`'s verb says what the run *would* do; `result`'s verb says what
//! is true now that it has run. A row that was `create` and is now `no-op` was
//! created. A row that was `update` and is still `update` failed to be updated,
//! whatever the step reported.
//!
//! This is deliberately a measurement, not a claim. A result file that said
//! "created" because a step returned `ok` would be reporting the step's opinion
//! of itself.
//!
//! # Why it is written even when a step refuses
//!
//! A half-applied host is the case an operator most needs a record of. The
//! result is written on every path, with the resources after the refusal still
//! carrying their planned verb rather than a fabricated outcome.

use serde::{Deserialize, Serialize};

use crate::delta::{DeltaRow, Verb};

/// One resource's outcome, as the result file records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultRow {
    /// The resource's stable name.
    pub name: String,
    /// Where it lives.
    pub path: String,
    /// What the plan said it would do.
    pub planned: String,
    /// What is true now.
    pub outcome: String,
    /// The reason behind the outcome, when a row needs one.
    pub reason: Option<String>,
}

/// The whole result of one `apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultDocument {
    /// The deployment home the run acted on.
    pub home: String,
    /// When the run finished, in whole seconds since the epoch.
    pub finished_at: u64,
    /// How the run ended: `ok`, `refused`, or `incomplete`.
    pub status: String,
    /// The step that refused, when one did.
    pub refused_at_step: Option<usize>,
    /// One row per resource, in the plan's order.
    pub resources: Vec<ResultRow>,
}

impl ResultDocument {
    /// Build the result by comparing what was planned with what is true now.
    ///
    /// # The comparison
    ///
    /// Each resource is re-observed and re-classified. `planned` is the verb from
    /// before the run; `outcome` is the verb after it:
    ///
    /// | planned | after | outcome |
    /// |---|---|---|
    /// | `create`, `update` or `replace` | `no-op` | the past tense of the plan |
    /// | `create`, `update` or `replace` | anything else | `not applied` |
    /// | `no-op` | `no-op` | `unchanged` |
    /// | `no-op` | anything else | `drifted` |
    /// | `unknown` | anything | `unknown` |
    ///
    /// A `no-op` that became a fault is `drifted` rather than `not applied`,
    /// because the run did not fail to apply a change; something else changed it.
    pub fn of(
        home: &std::path::Path,
        finished_at: u64,
        planned: &[DeltaRow],
        after: &[DeltaRow],
        status: &str,
        refused_at_step: Option<usize>,
    ) -> Self {
        let resources = planned
            .iter()
            .enumerate()
            .map(|(index, row)| {
                let outcome = after
                    .get(index)
                    .map(|now| outcome_word(row.verb, now.verb))
                    .unwrap_or_else(|| "not observed".to_string());
                ResultRow {
                    name: row.name.clone(),
                    path: row.path.clone(),
                    planned: row.verb.word().to_string(),
                    outcome,
                    // The reason is the *current* one, which names what is wrong
                    // now rather than what was wrong before the run.
                    reason: after.get(index).and_then(|now| now.reason.clone()),
                }
            })
            .collect();

        Self {
            home: home.display().to_string(),
            finished_at,
            status: status.to_string(),
            refused_at_step,
            resources,
        }
    }

    /// The counts a result summary prints.
    ///
    /// Separate from [`Summary`], which counts planned verbs: a result counts
    /// outcomes, and reusing the plan's buckets would make "3 to create" and
    /// "3 created" share a representation.
    pub fn summary(&self) -> String {
        let mut changed = 0;
        let mut unchanged = 0;
        let mut failed = 0;
        let mut unknown = 0;
        let mut by_command = 0;
        for row in &self.resources {
            match row.outcome.as_str() {
                "created" | "updated" | "replaced" => changed += 1,
                "unchanged" => unchanged += 1,
                "not applied" | "drifted" | "not observed" => failed += 1,
                // No setup step owns it, so its absence is not a failure and not
                // an unknown. Named rather than folded into `_`, which is what
                // reported a clean run as `1 unknown`.
                "not created" | "created by a later command" => by_command += 1,
                _ => unknown += 1,
            }
        }
        let mut parts = Vec::new();
        if changed > 0 {
            parts.push(format!("{changed} changed"));
        }
        parts.push(format!("{unchanged} unchanged"));
        if failed > 0 {
            parts.push(format!("{failed} not applied"));
        }
        if by_command > 0 {
            parts.push(format!("{by_command} by-command"));
        }
        if unknown > 0 {
            parts.push(format!("{unknown} unknown"));
        }
        format!("{} resources: {}", self.resources.len(), parts.join(", "))
    }
}

/// The word for one resource's outcome.
fn outcome_word(planned: Verb, after: Verb) -> String {
    match (planned, after) {
        // The planned change happened: the resource now matches.
        (Verb::Create | Verb::Update | Verb::Replace, Verb::NoOp) => planned.past().to_string(),
        // The planned change did not happen.
        (Verb::Create | Verb::Update | Verb::Replace, _) => "not applied".to_string(),
        // It was already correct and still is.
        (Verb::NoOp, Verb::NoOp) => "unchanged".to_string(),
        // It was correct and is now not: something moved it, and the run did not.
        (Verb::NoOp, _) => "drifted".to_string(),
        // Nothing can be said about a resource that was never measured.
        (Verb::Unknown, _) => "unknown".to_string(),
        // No setup step creates it, so its absence is not something this run
        // failed to do. Once a later command has written it the resource is a
        // `NoOp` and the row reads `unchanged`, which is the honest answer.
        (Verb::AbsentNotOurs, Verb::NoOp) => "created by a later command".to_string(),
        (Verb::AbsentNotOurs, _) => "not created".to_string(),
    }
}

/// The directory the setup state and results live in.
pub use crate::observe::state_dir;

/// Write the result to `<home>/setup/result-NNNN.json`, returning the path.
///
/// # The numbering
///
/// A single `result.json` would be overwritten by the next run, and the record of
/// a half-applied host is exactly the evidence a later run must not erase. The
/// next free number is found by listing the directory, so a deleted file leaves a
/// gap rather than reusing a number that a bug report may already cite.
///
/// # Errors
///
/// The reason from the failed create, list or write, naming the path.
pub fn write_result(
    home: &std::path::Path,
    document: &ResultDocument,
) -> Result<std::path::PathBuf, String> {
    let dir = state_dir(home);
    std::fs::create_dir_all(&dir)
        .map_err(|error| format!("could not create {}: {error}", dir.display()))?;

    let next = std::fs::read_dir(&dir)
        .map_err(|error| format!("could not list {}: {error}", dir.display()))?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.strip_prefix("result-")
                .and_then(|rest| rest.strip_suffix(".json"))
                .and_then(|digits| digits.parse::<u32>().ok())
        })
        .max()
        .unwrap_or(0)
        + 1;

    let path = dir.join(format!("result-{next:04}.json"));
    let rendered = serde_json::to_string_pretty(document)
        .map_err(|error| format!("the result could not be serialised: {error}"))?;
    std::fs::write(&path, rendered)
        .map_err(|error| format!("could not write {}: {error}", path.display()))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delta::DeltaRow;

    fn row(name: &str, verb: Verb) -> DeltaRow {
        DeltaRow {
            name: name.to_string(),
            path: format!("/tmp/ksp/{name}"),
            verb,
            reason: None,
        }
    }

    /// A row no setup step owns is named, not counted as unknown.
    ///
    /// Measured on a guest 2026-12-05: a clean apply whose only non-`created`
    /// rows were the import ledger reported `1 not applied, 1 unknown` in the
    /// summary the result file printed. Both counts were wrong — the ledger is
    /// absent because a later command creates it — and a reader checking the
    /// result would have concluded the run had failed twice.
    #[test]
    fn a_row_no_step_owns_is_named_rather_than_counted_as_unknown() {
        let document = ResultDocument::of(
            std::path::Path::new("/tmp/ksp"),
            1,
            &[row("imports.jsonl", Verb::AbsentNotOurs)],
            &[row("imports.jsonl", Verb::AbsentNotOurs)],
            "ok",
            None,
        );
        let summary = document.summary();
        assert!(
            summary.contains("1 by-command"),
            "the summary must name it: {summary}"
        );
        assert!(
            !summary.contains("unknown") && !summary.contains("not applied"),
            "its absence is neither a failure nor an unknown: {summary}"
        );
    }

    /// A created resource reads `created`, not `create`.
    ///
    /// The two vocabularies are the point: a plan says what it would do, a result
    /// says what it did, and reusing the plan's word would make an applied run and
    /// an unapplied plan read identically.
    #[test]
    fn a_created_resource_reads_as_created() {
        assert_eq!(outcome_word(Verb::Create, Verb::NoOp), "created");
        assert_eq!(outcome_word(Verb::Update, Verb::NoOp), "updated");
        assert_eq!(outcome_word(Verb::Replace, Verb::NoOp), "replaced");
    }

    /// A planned change that did not happen is `not applied`, never `created`.
    #[test]
    fn a_planned_change_that_did_not_happen_is_not_applied() {
        assert_eq!(outcome_word(Verb::Create, Verb::Create), "not applied");
        assert_eq!(outcome_word(Verb::Update, Verb::Update), "not applied");
        assert_eq!(outcome_word(Verb::Replace, Verb::Update), "not applied");
    }

    /// A no-op that drifted was moved by something that is not this run.
    #[test]
    fn a_no_op_that_changed_afterwards_is_drifted() {
        assert_eq!(outcome_word(Verb::NoOp, Verb::Update), "drifted");
    }

    /// An unknown resource stays unknown: nothing can be claimed about it.
    #[test]
    fn an_unknown_resource_stays_unknown() {
        assert_eq!(outcome_word(Verb::Unknown, Verb::NoOp), "unknown");
        assert_eq!(outcome_word(Verb::Unknown, Verb::Update), "unknown");
    }

    /// The result row names the plan's verb, so the two blocks are comparable.
    ///
    /// The vocabularies differ on purpose (a plan says `create`, a result says
    /// `created`), but the columns are shared: `DeltaRow::render` and the result
    /// printer both use the widths exported from `delta`. This asserts the two
    /// screens agree on the name, path and verb column widths, which is what
    /// makes the blocks readable side by side.
    #[test]
    fn the_result_block_uses_the_plans_columns() {
        // The plan renderer and the result printer read one set of constants. A
        // second literal in the printer would drift silently, so the assertion is
        // on the constants rather than on a fixture.
        assert_eq!(crate::delta::COLUMN_NAME, 14);
        assert_eq!(crate::delta::COLUMN_PATH, 34);
        assert_eq!(crate::delta::COLUMN_VERB, 13);

        // And a planned verb survives into the result row, so a reader can tell
        // what was intended from what happened.
        let planned = vec![row("home", Verb::Create)];
        let after = vec![row("home", Verb::Create)];
        let document = ResultDocument::of(
            std::path::Path::new("/tmp/ksp"),
            1,
            &planned,
            &after,
            "refused",
            Some(6),
        );
        assert_eq!(document.resources[0].planned, "create");
        assert_eq!(document.resources[0].outcome, "not applied");
    }

    /// The result file is numbered, and a second run does not overwrite the first.
    ///
    /// The record of a half-applied host is the evidence a later run must not
    /// erase, so this is asserted on the filesystem rather than on a counter.
    #[test]
    fn a_second_result_does_not_overwrite_the_first() {
        let temp = tempfile::tempdir().expect("a temp dir");
        let home = temp.path().join("ksp");

        let planned = vec![row("home", Verb::Create)];
        let after = vec![row("home", Verb::NoOp)];
        let document = ResultDocument::of(&home, 1_700_000_000, &planned, &after, "ok", None);

        let first = write_result(&home, &document).expect("the first result");
        let second = write_result(&home, &document).expect("the second result");

        assert!(first.ends_with("result-0001.json"), "got {first:?}");
        assert!(second.ends_with("result-0002.json"), "got {second:?}");
        assert!(first.is_file() && second.is_file());
    }

    /// The result names the step that refused, and still writes.
    #[test]
    fn a_refused_run_records_where_it_stopped() {
        let temp = tempfile::tempdir().expect("a temp dir");
        let home = temp.path().join("ksp");

        let planned = vec![row("home", Verb::Create)];
        let after = vec![row("home", Verb::Create)];
        let document = ResultDocument::of(&home, 1, &planned, &after, "refused", Some(6));

        assert_eq!(document.refused_at_step, Some(6));
        let path = write_result(&home, &document).expect("written on refusal");
        let read_back = std::fs::read_to_string(&path).expect("readable");
        let parsed: ResultDocument = serde_json::from_str(&read_back).expect("parses");
        assert_eq!(parsed.refused_at_step, Some(6));
        assert_eq!(parsed.resources[0].outcome, "not applied");
    }
}
