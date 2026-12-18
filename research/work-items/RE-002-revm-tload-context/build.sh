#!/usr/bin/env bash
# Run at the repository root with a fresh work/tload and locked crates cached.
set -eu
base=work/tload
mkdir "$base"
wave=research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_evm_alloy_revm_crypto
cp -r "$wave" "$base/pair"
sed -i 's/let mut evm = Context::mainnet().build_mainnet();/let mut db = revm::database::EmptyDB::default();\n    let mut evm = Context::mainnet().with_db(\&mut db).build_mainnet();/
 /black_box(evm.transact_one/a\    let mut other = Context::mainnet().build_mainnet();\n    let _ = black_box(other.transact_one(revm::context::TxEnv::default()));' "$base/pair/src/main.rs"
h=research/work-items/RE-002-node115-revm-alloy-wave18-census/harness
cp -r "$h" "$base/control"
sed -i 's/\.with_db(EmptyDBTyped::<std::convert::Infallible>::default())/.with_db(\&mut extra)/; /let mut evm_i =/i\        let mut extra = EmptyDBTyped::<std::convert::Infallible>::default();' "$base/control/lib_revm/src/lib.rs"
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
flags=revm/optional_balance_check,revm/optional_block_gas_limit,revm/optional_no_base_fee
for d in a b; do
    cargo +1.95.0 build --locked --offline --release --target-dir "$base/$d" \
        --manifest-path "$base/pair/Cargo.toml" --features "alloy-primitives/rand,$flags" \
        --config profile.release.package.w7_evm_alloy_revm_crypto.codegen-units=1
done
for features in "$flags" "alloy-primitives/rand,$flags"; do
    cargo +1.95.0 build --locked --offline --release --target-dir "$base/fx" --workspace \
        --manifest-path "$base/control/Cargo.toml" --features "$features" \
        --config profile.release.package.hl_node115_revm_w18_lib.codegen-units=1
done
