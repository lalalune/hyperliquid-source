set -eu
q=$(dirname "$0")
s=src/node115-certificate-caller
d=research/work-items/RE-008-node115-consensus-writer-depth
mkdir -p work
sha256sum "$s"/src/{lib,owners,retained,tree_release}.rs "$s"/Cargo.lock "$d/cleanup.rs" "$q/live.rs"
rustc -Vv
rustc -Vv | grep -qx "host: x86_64-unknown-linux-gnu"
rustc -Vv | grep -qx "commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860"
echo "6688e2eb81dc5947258d7644384dec30d164dc25554814a5ef661ba1a995760f  $d/cleanup.rs" | sha256sum -c -
cargo -V
sed '/^#\[global_allocator\]/,+1d' "$d/cleanup.rs" >work/i3926-tree.rs
cat "$q/live.rs" >>work/i3926-tree.rs
export CARGO_TARGET_DIR="$PWD/work/i3926-release"
for mode in debug release; do
    flags=()
    if [ "$mode" = release ]; then flags=(--release); fi
    cargo build --quiet --offline --locked --manifest-path "$s/Cargo.toml" "${flags[@]}"
    rustc --edition 2021 -O work/i3926-tree.rs -L dependency="$CARGO_TARGET_DIR/$mode/deps" --extern node115_certificate_caller="$CARGO_TARGET_DIR/$mode/libnode115_certificate_caller.rlib" -o work/i3926-tree
    work/i3926-tree
done
sha256sum "$s/tests/tree_release.rs"
python3 -B "$q/edges.py"
bash "$q/../block-release/check.sh" >work/i3926-tree-base
grep -E '^(test result|placed|7936|2160|1596)|hl-node$' work/i3926-tree-base
