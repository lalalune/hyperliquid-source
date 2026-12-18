#!/usr/bin/env bash
set -eu
packet=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir "$out"
cp -R research/work-items/RE-011-alt-evm-decoders/harness "$out/src"
cd "$out/src"
sed -i '/state::walk::<U256, B256>/a\    state::walk::<Address, Vec<node::Timed>>(std::hint::black_box(Default::default()));' l/src/lib.rs
sed -i 's/Vec<(Time, TransactionSigned)>/Vec<Timed>/g' l/src/node.rs
cat >>l/src/node.rs <<'RS'

#[repr(C)]
#[derive(De)]
pub struct Timed(pub Time, pub TransactionSigned);
RS
sed -i '/use_it::<BuildBlockContext>/a\    use_it::<Vec<node::TransactionSigned>>(b);' l/src/lib.rs
sed -i "s/De, Clone, Copy)] pub struct Nonce/Clone, Copy)] pub struct Nonce/" l/src/node.rs
cat "$packet/nonce.rs" >>l/src/node.rs
serde=( "$HOME"/.cargo/registry/src/*/serde_core-1.0.229 )
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=$PWD=/reconstruction/system-seq --remap-path-prefix=${serde[0]}=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core"
export CARGO_TARGET_DIR="$PWD/../target"
cargo +1.95.0 build -j5 --offline --locked --release --features bytes-seq
