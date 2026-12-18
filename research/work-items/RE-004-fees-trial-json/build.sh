#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
p=research/work-items/RE-004-fees-trial-json
state=research/work-items/RE-004-fees-optional-state/state.rs
d=work/fees-tracker-field
out=work/fees-trial-json
mkdir -p "$out"
rustc +1.95.0 -Vv
h=research/work-items/RE-002-node115-trading-state-encoders/harness
sha256sum "$state" "$p/trial.rs" "$h/Cargo.lock"
cargo +1.95.0 build --release -j3 --locked --offline --manifest-path "$h/Cargo.toml" \
    -p trading_state_encoders --lib --target-dir "$d/trade" >"$out/deps.log" 2>&1
libs=work/fees-tracker-field/trade/release/deps
# Compile the vendored JSON and memchr revisions used by the vote-fee probe.
(
out="$out/reader"
mkdir -p "$out"
deps=work/fees-tracker-field/trade/release/deps
one(){ test "$#" = 1 && test -f "$1" && printf '%s' "$1"; }
v=src/global-constants/vendor
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes)
rustc +1.95.0 "${flags[@]}" --crate-name memchr --crate-type rlib -Cembed-bitcode=yes \
    --cfg 'feature="std"' --cfg 'feature="alloc"' --out-dir "$out" "$v/memchr-2.8.2/src/lib.rs"
flags+=(-L dependency="$deps")
opts=(--extern "memchr=$out/libmemchr.rlib")
for dep in itoa serde_core zmij; do opts+=(--extern "$dep=$(one "$deps"/lib"$dep"-*.rlib)"); done
rustc +1.95.0 "${flags[@]}" --crate-name serde_json --crate-type rlib -Cembed-bitcode=yes \
    "${opts[@]}" --cfg 'feature="std"' --cfg 'feature="raw_value"' --cfg 'feature="unbounded_depth"' \
    --cfg 'feature="default"' --cfg 'fast_arithmetic="64"' --out-dir "$out" "$v/serde_json-1.0.152/src/lib.rs"
)
args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs" -L "dependency=$out/reader"
      --extern "serde_json=$out/reader/libserde_json.rlib")
for dep in serde tikv_jemallocator chrono; do
    files=("$libs/lib$dep-"*.rlib)
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    args+=(--extern "$dep=${files[0]}")
done
sed '0,/derive(De, Default)/s//derive(De)/' "$state" >"$out/model.rs"
cat "$p/trial.rs" >>"$out/model.rs"
sha256sum "$out/model.rs"
for run in a b derived; do
    src="$out/model.rs"
    if test "$run" = derived; then src="$state"; fi
    for form in plain io; do
        dir="$out/$run-$form"
        mkdir -p "$dir"
        opt=()
        if test "$form" = io; then opt=(--cfg io_context); fi
        rustc +1.95.0 "${args[@]}" --crate-name fee -Ccodegen-units=16 -Clto=thin -Cllvm-args=-threads=4             -Csave-temps -Csymbol-mangling-version=v0 --out-dir "$dir" "${opt[@]}" "$src"
        echo "$run $form"
        nm -SC "$dir"/fee.fee.*.rcgu.o | grep -E ' [Tt] .*deserialize_struct::<<fee::(FeeTrial|UserFeeState) '
    done
done
rustc +1.95.0 "${args[@]}" --test "$out/model.rs" -o "$out/tests"
"$out/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
