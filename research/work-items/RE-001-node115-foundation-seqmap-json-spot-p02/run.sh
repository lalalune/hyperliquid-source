#!/usr/bin/env bash
# Usage: run.sh OUTPUT_DIRECTORY   (from the repository root; writes the log text to stdout)
set -euo pipefail
p=research/work-items/RE-001-node115-foundation-seqmap-json-spot-p02
out=$(mkdir -p "$1" && cd "$1" && pwd)
echo "== target"; sha256sum artifacts/node/115/hl-node
echo "== toolchain"; rustc +1.95.0 --version; cargo +1.95.0 --version
echo "== build A: harness as committed (16 codegen units)"
bash $p/build.sh "$out/a"
(cd "$out/a/objects" && sha256sum *.rcgu.o | sha256sum | cut -c1-64)
echo "== verify A"
python3 $p/verify.py --rebuild "$out/a/objects" --self-test
echo "== build B: control without the three lookup users of the SpotUserState map"
rm -rf $p/control
cp -r $p/harness $p/control
sed -i '/spot_lookup as fn/d' $p/control/l/src/jsonx.rs
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps \
    cargo +1.95.0 rustc -p seqmap_json_visitors --bin seqmap_json_visitors --manifest-path $p/control/Cargo.toml \
    --offline --locked --release --quiet --target-dir "$out/b/target" -- -Clinker=true 2>/dev/null
mkdir -p "$out/b/objects"; cp "$out"/b/target/release/deps/seqmap_json_visitors-*.rcgu.o "$out/b/objects/"; rm -f "$out"/b/objects/*no-opt*
rm -rf $p/control
python3 - "$out/b/objects" <<'EOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("v", "research/work-items/RE-001-node115-foundation-seqmap-json-spot-p02/verify.py")
v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
bodies = v.compiled(sys.argv[1])
census, _ = v.census_from(sys.argv[1])
print("control B: Pairs::visit_seq bodies", len(bodies), "of 1082 bytes", sum(len(b[1]) == 1082 for b in bodies),
      "windows matched", [hex(w["start"]) for w in census["windows"]])
EOF
rm -rf "$out"
