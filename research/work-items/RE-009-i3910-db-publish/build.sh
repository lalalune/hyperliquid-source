#!/usr/bin/env bash
# RE-009 #3910. Assemble the offline base::fu build in a new directory.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
fu="$root/research/work-items/RE-009-node115-file-utils"
overlay="$root/research/work-items/RE-009-i3910-copy-file/overlay"
if [[ $# -lt 1 || $# -gt 2 || ( $# -eq 2 && $2 != --control ) ]]; then
    echo 'usage: build.sh NEW_DIR [--control]' >&2
    exit 2
fi
mkdir -p "$1"
out=$(cd "$1" && pwd)
ws="$out/ws"
mkdir "$ws"
cp -R "$fu/app" "$fu/base" "$here/Cargo.lock" "$ws/"
sed "s#\.\./\.\./\.\./#$root/#" "$fu/Cargo.toml" > "$ws/Cargo.toml"
# Same seven pinned path overrides as the existing copy_file packet.
cat >> "$ws/Cargo.toml" <<TOML
byteorder = { path = "$root/src/node115-db/vendor/byteorder-1.5.1" }
shlex = { path = "$root/src/node115-db/vendor/shlex-1.3.0" }
tikv-jemallocator = { path = "$root/src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0" }
tikv-jemalloc-sys = { path = "$root/src/node115-risk-spot-keyed-refresh/vendor/tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7" }
cc = { path = "$root/src/node115-risk-spot-keyed-refresh/vendor/cc-1.14.0" }
find-msvc-tools = { path = "$root/src/node115-risk-spot-keyed-refresh/vendor/find-msvc-tools-0.1.18" }
autocfg = { path = "$root/src/node115-l1-block-number-precompile/vendor/autocfg-1.5.2" }
TOML
cp "$overlay/sleep_retry.rs" "$here/runner.rs" "$here/marker.rs" "$here/parent.rs" "$ws/base/src/"
cp "$here/fixture.rs" "$ws/app/src/main.rs"
printf '\npub mod sleep_retry;\npub mod runner;\npub mod marker;\n' >> "$ws/base/src/lib.rs"
python3 - "$ws/base/src/fu.rs" <<'PY2'
import sys
from pathlib import Path
source = Path(sys.argv[1])
text = source.read_text()
start = text.index('fn parent_dir(')
end = text.index('pub fn tmp_path(', start)
source.write_text(text[:start] + 'include!("parent.rs");\n\n' + text[end:])
PY2
cat "$overlay/fu_copy.rs" "$here/publish.rs" >> "$ws/base/src/fu.rs"
if [[ $# -eq 2 ]]; then
    # Alternative Rust forms in the isolated workspace, before compilation.
    python3 - "$ws/base/src" <<'PY'
import sys
from pathlib import Path
d = Path(sys.argv[1])
for file, old, new in [
    ('parent.rs', 'let mut parent = parent_dir(path);\n    let selected = *parent.get_or_insert(path);',
                  'let parent = parent_dir(path);\n    let selected = parent.unwrap_or(path);'),
    ('runner.rs', 'let mut plan = Self { command: String::new(), capture: None };\n        plan.command = command?;',
                  'let plan = Self { command: command?, capture: None };'),
]:
    text = (d / file).read_text()
    if text.count(old) != 1:
        raise ValueError(file)
    (d / file).write_text(text.replace(old, new))
PY
fi
rustc +1.95.0 -vV
# rustc embeds the std Once Location in tmp_path. Reproduce the distribution path.
stdlib=$(rustc +1.95.0 --print sysroot)/lib/rustlib/src/rust
commit=$(rustc +1.95.0 -vV | sed -n 's/^commit-hash: //p')
test "$commit" = 59807616e1fa2540724bfbac14d7976d7e4a3860
RUSTFLAGS="-C save-temps --remap-path-prefix=$stdlib=/rustc/$commit" CARGO_TARGET_DIR="$out" cargo +1.95.0 build --locked --offline --release \
    --jobs 1 --manifest-path "$ws/Cargo.toml"
fixture=$(mktemp -d /tmp/db-publish.XXXXXXXX)
trap 'rm -rf "$fixture"' EXIT
"$out/release/app" "$fixture" "$fixture"
