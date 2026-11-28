#!/usr/bin/env bash
# Fail when the version being built has no CHANGELOG entry.
#
# # Why this exists
#
# `cargo-dist` finds `CHANGELOG.md` on its own, takes the section whose heading
# carries the releasing version, and puts that section into the release page.
# When it finds no such section it publishes the release with no "What changed"
# and **says nothing** — the release looks complete and a user reading it cannot
# tell what shipped. Five releases here were published that way before anyone
# noticed.
#
# A silent omission cannot be caught by reading the output of the thing that
# omits it. It is caught by asking a separate question: does a section exist for
# this version? That is the whole of this script.
#
# # What it checks, and what it deliberately does not
#
# It checks that a heading of the form `## [<version>] - <date>` exists and that
# the body under it is not empty. It does not judge the prose. A section that
# says "no user-visible change" is a correct entry, and a rule that demanded more
# would be a rule someone disables.
#
# The heading format is not a style preference: `parse-changelog`, which `dist`
# uses, matches `## [x.y.z] - YYYY-MM-DD`. An entry written `## v1.3.0` is
# skipped in silence, which is the exact failure this script exists to catch.
#
# Usage:
#   scripts/ksp-changelog.sh              # check the version in Cargo.toml
#   scripts/ksp-changelog.sh 1.2.0        # check a stated version
#   scripts/ksp-changelog.sh --selftest   # prove the verdicts
#
# Exit 0 when the version has a non-empty entry. Exit 1 when it does not, and say
# which heading would satisfy it. Exit 2 when it cannot tell what version is
# being checked, because that is a broken invocation rather than a missing note.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHANGELOG="${KSP_CHANGELOG:-$ROOT/CHANGELOG.md}"

# The version the manifest declares. `[workspace.package]` is the source the
# binary reads for `ksp version`, so a release whose notes name a different
# version would be a release whose own notes are about another release.
manifest_version() {
    python3 - "$ROOT/Cargo.toml" <<'PY'
import re, sys
try:
    text = open(sys.argv[1], encoding="utf-8").read()
except FileNotFoundError:
    sys.exit(f"{sys.argv[1]} does not exist")
m = re.search(r'^\[workspace\.package\](.*?)(?=^\[)', text, re.M | re.S)
if not m:
    sys.exit("no [workspace.package] table")
v = re.search(r'^version\s*=\s*"([^"]+)"', m.group(1), re.M)
if not v:
    sys.exit("no version in [workspace.package]")
print(v.group(1))
PY
}

# The section body for a version, or a non-zero exit and a reason.
section_body() {
    python3 - "$CHANGELOG" "$1" <<'PY'
import re, sys

path, version = sys.argv[1], sys.argv[2]
try:
    lines = open(path, encoding="utf-8").read().splitlines()
except FileNotFoundError:
    sys.exit(f"{path} does not exist")

# `parse-changelog` accepts a link reference on the heading. Any text between
# the closing bracket and the dash would make the heading invisible to it, so
# the pattern here is the same one it uses: version, then a dash.
heading = re.compile(r'^##\s+\[?v?' + re.escape(version) + r'\]?\s+-\s+\S')
start = next((n for n, line in enumerate(lines) if heading.match(line)), None)
if start is None:
    sys.exit(
        f"no `## [{version}] - <date>` heading.\n"
        f"The release would publish with no \"What changed\" and would not say so."
    )

# The body runs to the next `## ` heading.
end = next(
    (n for n in range(start + 1, len(lines)) if lines[n].startswith("## ")),
    len(lines),
)
body = "\n".join(lines[start + 1 : end]).strip()
if not body:
    sys.exit(f"the `## [{version}]` section is empty.")

words = len(re.findall(r"\S+", body))
print(f"{version}: {words} word(s) under `{lines[start].strip()}`")
PY
}

selftest() {
    local dir failed=0 keep
    keep="$(mktemp -d)"
    dir="$keep"

    # A section for the version, with prose: passes.
    printf '# Changelog\n\n## [1.2.0] - 2026-01-01\n\nSomething shipped.\n' > "$dir/good.md"
    # The heading a person writes from memory. `parse-changelog` skips it, so
    # this must fail or the check disagrees with the tool it protects.
    printf '# Changelog\n\n## v1.2.0\n\nSomething shipped.\n' > "$dir/nodate.md"
    # A section that exists and says nothing.
    printf '# Changelog\n\n## [1.2.0] - 2026-01-01\n\n## [1.1.0] - 2025-01-01\n\nOld.\n' > "$dir/empty.md"
    # Only another version: the release-shaped failure.
    printf '# Changelog\n\n## [1.1.0] - 2025-01-01\n\nOld.\n' > "$dir/wrongver.md"

    check() { # file expected-verdict
        KSP_CHANGELOG="$dir/$1" "$0" 1.2.0 >/dev/null 2>&1 && echo pass || echo fail
    }

    [ "$(check good.md)" = pass ]    || { printf 'selftest: a well-formed entry was refused\n' >&2; failed=1; }
    [ "$(check nodate.md)" = fail ]  || { printf 'selftest: `## v1.2.0` (no date) passed, but parse-changelog skips it\n' >&2; failed=1; }
    [ "$(check empty.md)" = fail ]   || { printf 'selftest: an empty section passed\n' >&2; failed=1; }
    [ "$(check wrongver.md)" = fail ]|| { printf 'selftest: a missing version passed\n' >&2; failed=1; }

    rm -rf "$keep"
    if [ "$failed" -eq 0 ]; then
        printf 'ksp-changelog: self-test passed (4 verdicts)\n'
    fi
    return "$failed"
}

if [ "${1:-}" = "--selftest" ]; then
    selftest
    exit $?
fi

version="${1:-}"
if [ -z "$version" ]; then
    if ! version="$(manifest_version 2>&1)"; then
        printf 'ksp-changelog: cannot read the version from Cargo.toml: %s\n' "$version" >&2
        exit 2
    fi
fi

if ! body="$(section_body "$version" 2>&1)"; then
    printf 'ksp-changelog: %s\n' "$body" >&2
    printf '\nAdd this to %s:\n\n' "$(basename "$CHANGELOG")" >&2
    printf '  ## [%s] - %s\n\n  What changed, in a sentence a user can act on.\n' \
        "$version" "$(date +%Y-%m-%d)" >&2
    exit 1
fi

printf 'ksp-changelog: %s\n' "$body"
