set -eu
export CARGO_TARGET_DIR=$PWD/$1
p=research/work-items/RE-008-alt-vote-trackers/harness
dirs=("$HOME"/.cargo/registry/src/*/serde_core-1.0.229)
test -d "${dirs[0]}"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 --remap-path-prefix=${dirs[0]}=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core"
(cd "$p" && cargo +1.95.0 build -j3 --release --offline --locked --target x86_64-unknown-linux-gnu)
