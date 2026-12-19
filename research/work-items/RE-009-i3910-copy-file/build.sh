#!/usr/bin/env bash
# Assemble and build the copy_file probe. Usage: build.sh OUT_DIR (prints the deps directory).
# The workspace is the RE-009-node115-file-utils base::fu probe plus overlay/: fu_copy.rs is
# appended to base/src/fu.rs, sleep_retry.rs becomes base::sleep_retry and the app calls the
# new functions. MIT.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
fu="$root/research/work-items/RE-009-node115-file-utils"
out=$(mkdir -p "$1" && cd "$1" && pwd)
ws="$out/ws"
rm -rf "$ws" && mkdir -p "$ws"
cp -r "$fu/app" "$fu/base" "$fu/Cargo.lock" "$ws/"
sed "s#\.\./\.\./\.\./#$root/#" "$fu/Cargo.toml" > "$ws/Cargo.toml"
# Registry crates missing from the offline cache, taken from the repository's vendored copies at
# the locked versions. Cargo records them as path sources, so --locked is not used.
cat >> "$ws/Cargo.toml" <<TOML
byteorder = { path = "$root/src/node115-db/vendor/byteorder-1.5.1" }
shlex = { path = "$root/src/node115-db/vendor/shlex-1.3.0" }
tikv-jemallocator = { path = "$root/src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0" }
tikv-jemalloc-sys = { path = "$root/src/node115-risk-spot-keyed-refresh/vendor/tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7" }
cc = { path = "$root/src/node115-risk-spot-keyed-refresh/vendor/cc-1.14.0" }
find-msvc-tools = { path = "$root/src/node115-risk-spot-keyed-refresh/vendor/find-msvc-tools-0.1.18" }
autocfg = { path = "$root/src/node115-l1-block-number-precompile/vendor/autocfg-1.5.2" }
TOML
cat "$here/overlay/fu_copy.rs" >> "$ws/base/src/fu.rs"
cp "$here/overlay/sleep_retry.rs" "$ws/base/src/sleep_retry.rs"
echo "pub mod sleep_retry;" >> "$ws/base/src/lib.rs"
python3 - "$ws/app/src/main.rs" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
old = "    b(is_dir(&p));\n"
assert s.count(old) == 1
s = s.replace(old, old + "    b(copy_file(&p, b(&p)).is_ok());\n    b(copy_file(b(&p), &p).is_ok());\n"
              "    b(base::sleep_retry::duration_from_seconds(b(1.5)));\n")
open(p, "w").write(s)
PY
find "$out/release/deps" -name '*.o' -delete 2>/dev/null || true
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out" cargo +1.95.0 build --offline --release \
  --manifest-path "$ws/Cargo.toml" >&2
echo "$out/release/deps"
