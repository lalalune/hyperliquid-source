#!/usr/bin/env bash
# Assemble and build the base::fu cp/touch probe; nothing is run. Usage: build.sh OUT_DIR (prints the deps dir).
# Workspace: RE-009-node115-tmp-path (base::fu probe, ensure_dirs with its own parent binding) plus overlay/:
# fu_cp.rs is appended to base/src/fu.rs, shell_run.rs goes at the top of impl Shell, the app calls the new
# functions. MIT.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
src="$root/research/work-items/RE-009-node115-tmp-path"
out=$(mkdir -p "$1" && cd "$1" && pwd)
ws="$out/ws"
rm -rf "$ws" && mkdir -p "$ws"
cp -r "$src/app" "$src/base" "$src/Cargo.lock" "$ws/"
sed "s|\.\./\.\./\.\./src/|$root/src/|" "$src/Cargo.toml" > "$ws/Cargo.toml"
cat "$here/overlay/fu_cp.rs" >> "$ws/base/src/fu.rs"
python3 - "$ws" "$here/overlay/shell_run.rs" <<'PYX'
import sys
ws, run = sys.argv[1], open(sys.argv[2]).read()
p = ws + "/base/src/shell.rs"
s = open(p).read()
assert s.count("impl Shell {\n") == 1
open(p, "w").write(s.replace("impl Shell {\n", "impl Shell {\n" + run))
p = ws + "/app/src/main.rs"
s = open(p).read()
old = "    b(is_dir(&p));\n"
assert s.count(old) == 1
s = s.replace(old, old + "    b(cp(&p, b(&p), b(true)).is_ok());\n    b(cp(b(&p), &p, b(false)).is_ok());\n"
              "    b(touch(&p).is_ok());\n    b(touch(b(&p)).is_ok());\n")
open(p, "w").write(s)
PYX
find "$out/release/deps" -name '*.o' -delete 2>/dev/null || true
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out" cargo +1.95.0 build --locked --release \
  --manifest-path "$ws/Cargo.toml" >&2
echo "$out/release/deps"
