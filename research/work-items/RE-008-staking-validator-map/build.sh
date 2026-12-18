#!/bin/bash
# Use a fresh work subdirectory. Static comparison only.
set -eu
p=research/work-items/RE-008-alt-state-type-decoders
o=$PWD/work/$1
mkdir "$o"
mkdir -p "$o/tree/harness"
cp -R "$p/harness/state" "$o/tree/harness/"
src=$o/tree/harness/state/l/src/lib.rs
sed -i "s/L1Map<User, ValidatorState>/L1Map<CValidator, ValidatorState>/g" "$src"
sed -i 's/walk_set::<User>/walk_set::<CValidator>/;s/L1Map<User, Proposal>/L1Map<Hash32, Proposal>/g' "$src"
for pair in 'CSigner, Time' 'CSigner, RetiredSigner' 'CValidator, CValidatorState' 'CValidator, Wei' 'User, StakingUserState' 'Hash32, Proposal'; do
    sed -i "/walk_set::<CValidator>/a\    walk::<$pair>(std::hint::black_box(Default::default()));" "$src"
done
echo "b6f2b0da252f3d605e9a40932a58f2bdea6063bb80ca50108a5f47336bdbe472  $src" | sha256sum -c -
extra=()
if [[ ${2:-} == control ]]; then extra+=(-Cllvm-args=-disable-constant-hoisting); fi
export CARGO_TARGET_DIR="$o/objects"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true --remap-path-prefix=$PWD/src/node-runtime/vendor/rmp-serde-1.3.0=/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde"
cd "$o/tree/harness/state"
cargo +1.95.0 rustc -p alt_state_decode_bin --release --offline --locked -j2 \
    --target x86_64-unknown-linux-gnu --features full -- -Cllvm-args=-import-instr-limit=95 "${extra[@]}"
