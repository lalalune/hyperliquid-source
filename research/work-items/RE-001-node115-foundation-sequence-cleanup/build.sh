set -eu
test ! -e "$1"
rustc +1.95.0 -Vv
p=research/work-items/RE-008-alt-spot-evm-outcome/harness
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
cargo +1.95.0 rustc -p alt_state_decode_bin -j4 --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir "$1" -- -Clinker=true
for packet in RE-001-node115-foundation-smallmap-content-wave5 RE-001-node115-p06-l1map-readers RE-008-node115-vendored-p02-decoders RE-011-alt-evm-decoders; do
    d=research/work-items/$packet
    if [ -d "$d/harness" ]; then d=$d/harness/b; fi
    cargo +1.95.0 rustc -j4 --release --offline --locked --manifest-path "$d/Cargo.toml" \
        --target-dir "$1/$packet" -- -Clinker=true
done
