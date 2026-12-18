#!/usr/bin/env bash
# Run at the repository root with fresh output directories and locked crates cached.
set -eu
p=$(dirname "$0")
h=research/work-items/RE-002-i3929-revm-alloy-ruint-tls-census/harness
base=work/revm-features
mkdir "$base"
cp -r "$h" "$base/borrow"
sed -i 's/\.with_db(DummyDb)$/.with_db(\&mut db)/; /let mut evm1 =/i\    let mut db = DummyDb;' "$base/borrow/lib_ra/src/lib.rs"
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
two=revm/optional_balance_check,revm/optional_block_gas_limit
three=$two,revm/optional_no_base_fee
for mode in a b value norand two; do
    manifest="$base/borrow"
    features=alloy-primitives/rand,$three
    case "$mode" in
        value) manifest="$h" ;;
        norand) features=$three ;;
        two) features=alloy-primitives/rand,$two ;;
    esac
    cargo +1.95.0 build --locked --offline --release --target-dir "$base/$mode" \
        --manifest-path "$manifest/Cargo.toml" --workspace --features "$features"
done
d="$base/b/release/deps"
rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes -Ldependency="$d" \
    --extern revm="$(echo "$d"/librevm-*.rlib)" "$p/layout.rs" --emit=obj -o "$base/layout.o"
wave=research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_evm_alloy_revm_crypto
cp -r "$wave" "$base/wave"
sed -i 's/let mut evm = Context::mainnet().build_mainnet();/let mut db = revm::database::EmptyDB::default();\n    let mut evm = Context::mainnet().with_db(\&mut db).build_mainnet();/' "$base/wave/src/main.rs"
for mode in a b two; do
    features=alloy-primitives/rand,$three
    if [ "$mode" = two ]; then features=alloy-primitives/rand,$two; fi
    cargo +1.95.0 build --locked --offline --release --target-dir "$base/wave-$mode" \
        --manifest-path "$base/wave/Cargo.toml" --features "$features"
done
