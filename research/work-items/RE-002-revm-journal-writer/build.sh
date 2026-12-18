#!/usr/bin/env bash
# Root of the checkout. Only compile the probe, never run it.
set -eu
p=$(dirname "$0")
base=work/revm-journal
wave=research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_evm_alloy_revm_crypto
mkdir "$base"
cp "$wave"/Cargo.{toml,lock} "$base/"
cp -r "$p/src" "$base/"
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for dir in a b; do
    for units in 8 1; do
        if [ "$dir" = b ] && [ "$units" = 1 ]; then continue; fi
        cargo +1.95.0 build --locked --offline --release --target-dir "$base/$dir" \
          --manifest-path "$base/Cargo.toml" \
          --features alloy-primitives/rand,revm/optional_balance_check,revm/optional_block_gas_limit,revm/optional_no_base_fee \
          --config "profile.release.package.w7_evm_alloy_revm_crypto.codegen-units=$units"
        find "$base/$dir/release/deps" -name "w7_evm*" -samefile "$base/$dir/release/w7_evm_alloy_revm_crypto" -printf "%f\n" > "$base/$dir/$units.id"
    done
done
