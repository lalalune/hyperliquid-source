#!/usr/bin/env bash
# build.sh OUT FEATURES [USERS]: stage the alt-state decoder harness and build it; objects end up in OUT/objects.
# USERS are Rust statements added to exercise_all (an extra never-inlined map or set consumer).
set -eu
root=$(git rev-parse --show-toplevel)
out=$(realpath -m "$1"); features=$2; users=${3:-}
test ! -e "$out"
mkdir -p "$out/a/b/c/d" "$out/objects"            # the harness patches crates five levels up
ln -s "$root/src" "$out/src"; ln -s "$root/research" "$out/research"
src=$out/a/b/c/d/state
cp -R "$root/research/work-items/RE-008-alt-state-type-decoders/harness/state" "$src"
lib=$src/l/src/lib.rs
grep -qF 'pub struct EpochState { pub validator_states: L1Map<Validator, ValidatorState>, pub start_time: Time }' "$lib"
sed -i '/pub struct EpochState {/s/pub start_time:/#[serde(default = "missing::unix_epoch")] pub start_time:/' "$lib"
USERS=$users python3 - "$lib" <<'P'
import os, sys
p = sys.argv[1]; s = open(p).read(); mark = "pub fn exercise_all(b: &[u8]) {\n"
assert s.count(mark) == 2
open(p, "w").write(s.replace(mark, mark + "    " + os.environ["USERS"] + "\n"))
P
remap=
for d in "$out" "$root"; do remap="$remap --remap-path-prefix=$d/src/node-runtime/vendor/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"; done
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/target
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true -C llvm-args=-import-instr-limit=70 $remap"
cd "$src"
cargo +1.95.0 rustc -p alt_state_decode_bin --release --offline --locked --target x86_64-unknown-linux-gnu -j "${JOBS:-4}" \
    --features "$features" -- -Cllvm-args=-import-instr-evolution-factor=0.5
mv "$out"/target/x86_64-unknown-linux-gnu/release/deps/*.rcgu.o.rcgu.o "$out/objects/"
rm -rf "$out/target"
