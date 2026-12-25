set -eu
p=research/work-items/RE-001-i11390-p03-rayon-install-execute
t=${1:?new target directory}
rustc +1.95.0 -V
root=$(pwd)
RUSTFLAGS="-C save-temps --remap-path-prefix=$root=/src" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
    CARGO_TARGET_DIR="$t" cargo +1.95.0 build --release --offline --locked --manifest-path $p/harness/Cargo.toml 2>&1 | tail -1
python3 -B $p/packet.py --packet $p --verify "$t/release/deps"
python3 -B $p/packet.py --packet $p --sizes "$t/release/deps" 'StackJob.*Job\$GT\$7execute'
