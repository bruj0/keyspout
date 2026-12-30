//! Teams are not in the first release. The team trust design (D6) is open, so
//! every team verb refuses with the reason, and nothing pretends to work.

use crate::cli::TeamCmd;
use crate::ops::KspError;

pub fn run(cmd: TeamCmd) -> Result<i32, KspError> {
    let what = match cmd {
        TeamCmd::Join { .. } => "join",
        TeamCmd::List => "list",
        TeamCmd::Members { .. } => "members",
        TeamCmd::Leave { .. } => "leave",
    };
    Err(KspError::Usage(format!(
        "`ksp team {what}` is not in this release: how one member trusts another \
         member's agent key (D6) is still open; your own vault works with \
         `ksp secret`, `ksp import` and `ksp share`"
    )))
}
