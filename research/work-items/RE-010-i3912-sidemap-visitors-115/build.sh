#!/usr/bin/env bash
set -eu
out=$1
test ! -e "$out"
T=$out/tree
D=research/work-items/RE-010-alt-action-deserializers/harness
S=src/node115-alt-trading-action-deserialize
mkdir -p "$T"
cp -r --parents "$D" "$S" "$T"
for p in src/*; do
    if [ -d "$p" ] && [ "$p" != "$S" ]; then ln -s "$PWD/$p" "$T/src/"; fi
done
p=research/work-items/RE-012-node115-tuple-line-writers
ln -s "$PWD/$p" "$T/$p"
export CARGO_BUILD_JOBS=2 RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=5
triple=x86_64-unknown-linux-gnu
for variant in original array; do
    if [ "$variant" = array ]; then
        sed -i -e 's/SideMap<T = UnvalidatedString>(pub (T, T))/SideMap<T = UnvalidatedString>(pub [T; 2])/' \
               -e 's/StandaloneOutcome { side_names: SideNames }/StandaloneOutcome { side_names: SideMap }/' \
               "$T/$S/src/outcome.rs"
    fi
    base=$out/$variant
    export CARGO_TARGET_DIR="$PWD/$base"
    cargo +1.95.0 rustc --release --offline --locked --target "$triple" \
        --manifest-path "$T/$D/Cargo.toml" --bin alt-action-harness \
        --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-link-lib=["c"]' \
        --config 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]' \
        -- -Clinker=true
    d=$base/$triple/release/deps
    o="$out/$variant-direct/$triple/release/deps"
    mkdir -p "$o"
    flags=("-Ldependency=$d" "-Ldependency=$base/release/deps")
    for lib in node115_alt_trading_action_deserialize serde rmp_serde; do
        files=("$d/lib$lib-"*.rlib)
        flags+=(--extern "$lib=${files[0]}")
    done
    rustc +1.95.0 "${flags[@]}" --target "$triple" --edition 2021 -Copt-level=3 \
        -Coverflow-checks=on -Clto=thin -Csave-temps -Clinker=true -Ccodegen-units=3 \
        --crate-name alt_action_harness -Cmetadata=side --out-dir "$o" "$(dirname "$0")/direct.rs"
done
