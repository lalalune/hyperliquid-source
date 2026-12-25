#!/usr/bin/env bash
# Usage: build.sh OUT. Copies the RE-002-node115-elf-json-small-map harness to OUT/probe, makes its vendor
# paths absolute, keeps only model m_20 (the model that fits SmallMap::deserialize 0x2d929f0), appends
# firewall.rs (FirewallIps newtype + from_str user) and builds it offline with that packet settings and its
# drop_by_reference feature (rustc 1.95.0, release, ThinLTO, 16 units, v0 mangling, -Csave-temps).
# Nothing is linked or run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
src="$root/research/work-items/RE-002-node115-elf-json-small-map"
out=$(mkdir -p "$1" && cd "$1" && pwd)
rm -rf "$out/probe"
mkdir -p "$out/probe"
cp -r "$src/Cargo.toml" "$src/Cargo.lock" "$src/src" "$src/pairs" "$src/small_map" "$out/probe/"
sed -i "s|\.\./\.\./\.\./src/|$root/src/|" "$out/probe/Cargo.toml"
cp "$here/models.rs" "$out/probe/models.rs"
cat "$here/firewall.rs" >> "$out/probe/src/main.rs"
python3 - "$out/probe/src/main.rs" <<'PY'
import sys
p = sys.argv[1]; s = open(p).read(); old = "black_box($name as *const ());"
assert s.count(old) == 1
open(p, "w").write(s.replace(old, old + " black_box(fw as *const ());"))
PY
cd "$out/probe"
RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --offline --locked --release --quiet \
    --target-dir "$out/target" --features drop_by_reference -- -Csave-temps -Clinker=true
ls "$out"/target/release/deps/json_small_map-*-cgu.*.rcgu.o >/dev/null
