#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=${1:?fresh work/subdirectory/build}
[[ "$d" =~ ^work/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+$ && ! -e "$d" ]]
h=research/work-items/RE-015-node115-info-api-identity-batch-10/harness
v=research/work-items/RE-008-node115-serde-json-newtype-variant/harness/vendor/impl-serde-0.4.0
src=research/work-items/RE-001-node115-info-request-owned/request.rs
RUSTFLAGS=--cap-lints=allow cargo +1.95.0 build --offline --locked -j3 --release \
    --manifest-path "$h/Cargo.toml" --target-dir "$d/target" -p myinner --features serde_json/raw_value
deps=$d/target/release/deps
flags=(--edition=2021 -O -Coverflow-checks=yes -L dependency="$deps" --extern serde="$(echo "$deps"/libserde-*.rlib)")
rustc +1.95.0 "${flags[@]}" --crate-name impl_serde --crate-type rlib --out-dir "$d" "$v/src/lib.rs"
for mode in fields split short; do
    out=$d/$mode
    mkdir "$out"
    sed 's@\.\./\.\./\.\./research/@../../../../research/@;s/Option<Address>/Option<HexAddress>/g' "$src" >"$out/request.rs"
    cat "$p/address.rs" >>"$out/request.rs"
    n=3
    if [[ "$mode" == split ]]; then n=4; fi
    if [[ "$mode" == short ]]; then
        sed -i 's/HexAddress(pub \[u8; 20\])/HexAddress(pub [u8; 19])/' "$out/request.rs"
    fi
    rustc +1.95.0 --edition=2024 --crate-name request --crate-type=cdylib -O -Coverflow-checks=yes \
        -Ccodegen-units="$n" -Clto=thin -Clinker=true -Csave-temps -Cllvm-args=-threads=3 \
        --remap-path-prefix="$out=probe" "$out/request.rs" --out-dir "$out" -L dependency="$deps" \
        --extern serde="$(echo "$deps"/libserde-*.rlib)" --extern serde_json="$(echo "$deps"/libserde_json-*.rlib)" \
        --extern impl_serde="$d/libimpl_serde.rlib"
done
(cd "$d" && ar x libimpl_serde.rlib && sha256sum impl_serde.*.o {fields,split,short}/request.{rs,request*.o})
