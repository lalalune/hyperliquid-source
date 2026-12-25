set -eu
p=research/work-items/RE-001-i11390-p03-kzg-read-scalar
t=${1:?new target directory}
rustc +1.95.0 -V
root=$(pwd)
RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_INCREMENTAL=0 \
    CARGO_TARGET_DIR="$t" cargo +1.95.0 build --release --offline --locked --manifest-path $p/harness/Cargo.toml \
    --config 'profile.release.package.revm-precompile.codegen-units=15' 2>&1 | tail -1
python3 -B $p/packet.py --packet $p --verify "$t/release/deps"
python3 -B $p/packet.py --packet $p --sizes "$t/release/deps" 'kzg_point_evaluation4blst21read_scalar_canonical'
