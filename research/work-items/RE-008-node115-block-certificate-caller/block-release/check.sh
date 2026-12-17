set -eu
q=$(dirname "$0")
s=src/node115-certificate-caller
d=research/work-items/RE-008-node115-consensus-writer-depth
mkdir -p work
sha256sum "$s"/src/{lib,owners,retained}.rs "$s"/Cargo.lock "$d/cleanup.rs" "$q/drop.rs"
rustc -Vv
cargo -V
sed '/^#\[global_allocator\]/,+1d' "$d/cleanup.rs" >work/i3926-record.rs
cat "$q/drop.rs" >>work/i3926-record.rs
export CARGO_TARGET_DIR="$PWD/work/i3926-release"
for mode in debug release; do
    flags=()
    if [ "$mode" = release ]; then flags=(--release); fi
    cargo build --quiet --offline --locked --manifest-path "$s/Cargo.toml" "${flags[@]}"
    rustc --edition 2021 -O work/i3926-record.rs -L dependency="$CARGO_TARGET_DIR/$mode/deps" --extern node115_certificate_caller="$CARGO_TARGET_DIR/$mode/libnode115_certificate_caller.rlib" -o work/i3926-record
    work/i3926-record
done
sha256sum "$s/tests/block_release.rs"
python3 -B "$q/edges.py"
bash "$q/../validation-replay/check.sh" >work/i3926-val
grep -E '^(test result|placed|7936|2160|7,936)|hl-node$' work/i3926-val
