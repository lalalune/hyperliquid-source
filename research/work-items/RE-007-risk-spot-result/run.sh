#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
seq=research/work-items/RE-007-risk-spot-clearinghouse-sequence
src=research/work-items/RE-001-node115-foundation-bytes-visit-seq-cgu/harness
out=$(mktemp -d work/risk-spot-cleanup.XXXXXXXX)
echo "$out" >&2
cp -R "$src" "$out/harness"
h="$out/harness"
sed -i 's/"inline-more"/"inline-more", "allocator-api2"/' "$h/l/Cargo.toml"
echo 'allocator-api2 = { path = "../../../research/work-items/RE-008-node115-serde-json-newtype-variant/harness/vendor/allocator-api2-0.2.18" }' >>"$h/Cargo.toml"
sed -i 's|../../../../src/|../../../src/|g' "$h/Cargo.toml"
cp "$seq/Cargo.lock" "$h/"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
export RUSTFLAGS="--remap-path-prefix=$PWD=. --remap-path-prefix=$PWD/src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2=/home/ubuntu/hl/code_Mainnet/z_vendor/hashbrown-0.15.2 -Csymbol-mangling-version=v0"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0
dep=$out/deps
cargo +1.95.0 build --manifest-path "$h/l/Cargo.toml" --lib --locked --offline --release -j2 --target x86_64-unknown-linux-gnu --target-dir "$dep" >"$out/cargo.log" 2>&1
d=$dep/x86_64-unknown-linux-gnu/release/deps
args=(-Ldependency="$d" -Ldependency="$dep/release/deps")
for name in alt_u256 serde rmp rmp_serde bytes hashbrown rustc_hash indexmap; do
    files=("$d"/lib"$name"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$name=${files[0]}")
done
cp -R "$h/l/src" "$out/src"
# Apply only to the throwaway type library used in the binary probe.
python3 - "$out/src/spot_evm.rs" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
text = p.read_text()
for before, after in [
    ("    #[serde(default)]\n    pub native_token:", "    pub native_token:"),
    ("pub eec: EvmEscrowCounter,", "pub eec: exch::BucketCounter,"),
    ("pub pmr: L1Map<User, BTreeSet<Token>>,", "pub pmr: PortfolioMarginReturns,"),
]:
    assert text.count(before) == 1
    text = text.replace(before, after)
p.write_text(text + "\n#[derive(De, Default)]\npub struct PortfolioMarginReturns(pub L1Map<User, BTreeSet<Token>>);\n")
PY
cat "$seq/root.rs" >>"$out/src/lib.rs"
sed -i -e 's/^pub fn run(/pub(crate) fn run(/' -e 's/^pub fn exercise_all(/fn exercise_all(/' -e 's/^mod spot_evm;/pub mod spot_evm;/' "$out"/src/*.rs
sed '/^fn main()/,$d' "$h/b/src/main.rs" >"$out/probe.rs"
dispatch=research/work-items/RE-007-risk-spot-clearinghouse-dispatch
sed '$d' "$dispatch/entry.rs" >>"$out/probe.rs"
cat "$p/capture.rs" >>"$out/probe.rs"
args+=(--edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Ccodegen-units=16 -Coverflow-checks=yes -A unused)
rustc +1.95.0 "${args[@]}" -Cembed-bitcode=yes --crate-type=rlib --crate-name state "$out/src/lib.rs" --out-dir "$out"
for variant in a b direct; do
    if [[ $variant == direct ]]; then
        sed '/^    std::hint::black_box(read_error/,$d' "$out/probe.rs" >"$out/main.rs"
        printf '%s\n' '    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());' '}' >>"$out/main.rs"
        cp "$out/main.rs" "$out/probe.rs"
    fi
    mkdir "$out/$variant"
    rustc +1.95.0 "${args[@]}" --extern state="$out/libstate.rlib" -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-import-instr-limit=75 --cfg retain --out-dir "$out/$variant" "$out/probe.rs"
done
python3 -B "$p/verify.py" "$out" "$@"
