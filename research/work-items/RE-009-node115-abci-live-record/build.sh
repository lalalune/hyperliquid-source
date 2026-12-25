set -euo pipefail
p=$(dirname "$0")
b=$1
mkdir -p "$b"
b=$(realpath "$b")
deps=$b/release/deps
RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build -j2 --locked --offline --release \
  --manifest-path research/work-items/RE-010-node115-l1-shared-hash-byte-matches/harness/Cargo.toml -p tikv-jemallocator --target-dir "$b"
jem=("$deps"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
rust=(rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=1)
# Use the later 12-byte clock boundary from the transition experiment.
sed 's/clock: \[u64; 2\]/clock: [u32; 3]/' "$p/../RE-009-node115-abci-maintenance-identity/tracker_boundary.rs" > "$b/bridge.rs"
"${rust[@]}" --crate-type=rlib -Clto=off -Cembed-bitcode=yes -Ccodegen-units=1 "$b/bridge.rs" --out-dir "$b"
for mode in l1 abci; do
  mkdir -p "$b/$mode"
  "${rust[@]}" -L "dependency=$deps" --extern "tikv_jemallocator=${jem[0]}" --extern "bridge=$b/libbridge.rlib" \
    --emit=obj --cfg live --cfg "$mode" -Clto=thin -Ccodegen-units=3 -Cllvm-args=-import-instr-limit=160 \
    "$p/boundary.rs" --out-dir "$b/$mode"
done
