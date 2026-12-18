#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
src=research/work-items/RE-001-node115-foundation-bytes-visit-seq-cgu/harness
out=$(mktemp -d work/risk-spot-seq.XXXXXXXX)
echo "$out" >&2
cp -R "$src" "$out/harness"
h="$out/harness"
sed -i 's/"inline-more"/"inline-more", "allocator-api2"/' "$h/l/Cargo.toml"
echo 'allocator-api2 = { path = "../../../research/work-items/RE-008-node115-serde-json-newtype-variant/harness/vendor/allocator-api2-0.2.18" }' >>"$h/Cargo.toml"
sed -i 's|../../../../src/|../../../src/|g' "$h/Cargo.toml"
cp "$p/Cargo.lock" "$h/"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
export RUSTFLAGS="--remap-path-prefix=$PWD=. -Csymbol-mangling-version=v0"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0
dep=work/risk-spot-seq-deps
cargo +1.95.0 build --manifest-path "$h/l/Cargo.toml" --lib --locked --offline --release -j4 --target x86_64-unknown-linux-gnu --target-dir "$dep" >"$out/cargo.log" 2>&1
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
cat "$p/root.rs" >>"$out/src/lib.rs"
sed '/^fn main()/,$d' "$h/b/src/main.rs" >"$out/probe.rs"
cat "$p/entry.rs" >>"$out/probe.rs"
cp "$p/entry.rs" "$out/"
args+=(--edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Ccodegen-units=16 -Coverflow-checks=yes -Clto=thin -Cllvm-args=-import-instr-limit=75 -A unused)
for build in a c b d; do
    flags=()
    case "$build" in c|d) flags=(--cfg retain) ;; esac
    mkdir "$out/$build"
    rustc +1.95.0 "${args[@]}" "${flags[@]}" -Csave-temps -Clinker=true --out-dir "$out/$build" "$out/probe.rs"
done
rustc +1.95.0 "${args[@]}" --test "$out/entry.rs" -o "$out/tests"
"$out/tests" --test-threads=1 | sed 's/; finished in .*//'
python3 -B "$p/compare.py" "$out" "$@"
