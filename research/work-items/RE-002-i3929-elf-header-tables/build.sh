set -eu
hyper=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/hyper-0.14.29)
test "${#hyper[@]}" = 1
test -f "$hyper/Cargo.toml"
export RUSTFLAGS="-C save-temps --remap-path-prefix=$hyper=/home/ubuntu/hl/code_Mainnet/z_vendor/hyper"
cargo +1.95.0 build --release --locked --offline -j4 --manifest-path research/work-items/RE-002-i3929-h2-tracing-log-census/harness/Cargo.toml --target-dir "work/$1"
