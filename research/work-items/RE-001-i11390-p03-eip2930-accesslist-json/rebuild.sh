set -eu
p=research/work-items/RE-001-i11390-p03-eip2930-accesslist-json
h=research/work-items/RE-002-node115-deps-wave-alloy-serde
t=${1:?new target directory}
rustc +1.95.0 -V
root=$(pwd)
RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=8 \
    CARGO_TARGET_DIR="$t" cargo +1.95.0 build --release --offline --locked --features encode --manifest-path $h/Cargo.toml 2>&1 | tail -1
python3 -B $p/packet.py --packet $p --verify "$t/release/deps"
python3 -B $p/packet.py --packet $p --sizes "$t/release/deps" 'AccessListItem.*9serialize'
