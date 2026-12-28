#!/usr/bin/env bash
# Recreate the watcher call graph in a scratch tree. Run from the repository root.
set -euo pipefail
root=${1:?provide an empty work/tracker-models.XXXXXXXX directory}
test "$(realpath "$root/..")" = "$PWD/work"
test -d "$root" && test -z "$(ls -A "$root")" || exit 1
here=$(dirname "$0")
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
mode=wide
stem=research/work-items/RE-001-node115-critical-rules-reload
dir="$root/$mode/harness"
mkdir -p "$dir"
cp -r "$stem/harness/." "$dir/"
sed -i 's/features = \["now"\]/features = ["now", "serde"]/' "$dir/base/Cargo.toml"
sed -i '/^\/\/\/ One rule/d;s/pub until: u64, pub other: u64/pub until: chrono::NaiveDateTime/' "$dir/base/src/crit.rs"
 sed -n '/^pub fn is_ignored/,$p' research/work-items/RE-002-i3929-p01-crit-msg-ignore-check/harness/src/lib.rs |sed 's/\&NaiveDateTime/\&chrono::NaiveDateTime/' >>"$dir/base/src/crit.rs"
 sed -i '/^fn main()/a\    black_box(base::crit::is_ignored as *const ());' "$dir/app/src/main.rs"
 cat >>"$dir/base/src/crit.rs" <<'RS'
#[derive(Deserialize, Serialize)]
pub struct BugAlertAck {pub code_location: String, pub last_seen_before: chrono::NaiveDateTime}
#[derive(Deserialize, Serialize, Default)]
pub struct BugAlertAcks(pub Vec<BugAlertAck>);
impl Tracked for BugAlertAcks { const NAME: &'static str = "bug_alert_ack"; }
#[inline(never)]
pub fn acknowledgements() -> FileModTimeTracker<BugAlertAcks> { FileModTimeTracker::tracked() }
RS
sed -i '/^fn main()/a\    black_box(base::crit::acknowledgements as *const ());' "$dir/app/src/main.rs"
fu=research/work-items/RE-001-i3906-foundation-dec24-wave7/harness/base/src/fu.rs
src=$dir/base/src/u.rs
sed -i '/^\/\/\/ Stand-in for the writer/,$d' "$src"
{
 echo 'use anyhow::Result; use std::path::Path; use node115_base::build_mode::cached_arguments as arguments;'
 sed -n '/^pub fn is_dir/,/^}/p' "$fu" |sed '1i#[inline(never)]'
 sed -n '/^fn parent_dir/,/^}/p; /^pub fn ensure_dirs/,/^}/p; /^\/\/\/ Stand-in for the publication/,/^}/p; /^fn is_rmp/,/^}/p; /^pub fn write_typed/,/^}/p' "$fu" |sed '/^pub fn write_typed/i#[track_caller]'|sed 's/pub fn write_typed/pub fn write_to_file/'
} >>"$src"
export RUSTFLAGS='-Clinker=/usr/bin/true -Csave-temps -Csymbol-mangling-version=v0 -Awarnings'
cat >>"$dir/base/src/crit.rs" <<'RS'
pub fn contracts(path: &str) -> anyhow::Result<std::collections::BTreeMap<String,String>> {
    crate::u::read_from_file(path)
}
pub fn text(path: &str) -> anyhow::Result<String> {crate::u::read_from_file(path)}
pub fn more_text(path: &str) -> anyhow::Result<String> {crate::u::read_from_file(path)}
RS
sed -i '/^fn main()/a\    black_box(base::crit::contracts as *const ());\n    black_box(base::crit::text as *const ());\n    black_box(base::crit::more_text as *const ());' "$dir/app/src/main.rs"
# chrono's existing optional serde dependency is the only new lock edge.
sed -i '/^name = "chrono"$/,/^]$/ { /"num-traits",/a\ "serde",
}' "$dir/app/Cargo.lock"
build() {
    cargo +1.95.0 build --locked --offline --release --manifest-path "$dir/app/Cargo.toml" \
        --target-dir "$root/$1" --target x86_64-unknown-linux-gnu
}
build control
sed -i '/black_box(std::panic::Location::caller());/d' "$src"
build wide
export RUSTFLAGS='-C save-temps'
base=research/work-items/RE-001-node115-foundation-tracker-load
cargo +1.95.0 build --release --locked --offline --features named-result \
    --manifest-path "$base-or-default/harness/Cargo.toml" --target-dir "$root/named"
cargo +1.95.0 build --release --locked --offline \
    --manifest-path "$base-paths/harness/Cargo.toml" --target-dir "$root/path"
bash "$here/test-model.sh" "$root"
