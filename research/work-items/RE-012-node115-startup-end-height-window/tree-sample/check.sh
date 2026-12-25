set -euo pipefail
c=src/node115-bulk-path-tree
p=research/work-items/RE-012-node115-startup-end-height-window/tree-sample
d=$(mktemp -d work/sample.XXXXXXXX)
rustc -V
cargo -V
python3 -V
sha256sum "$c"/{Cargo.lock,src/lib.rs,src/sample.rs,tests/sampling.rs}
python3 -B research/work-items/RE-012-node115-bulk-path-tree/replica-lookup/replay.py
for profile in debug release; do
    flags=()
    opt=0
    if [[ $profile == release ]]; then flags=(--release); opt=3; fi
    cargo build --offline --locked --manifest-path "$c/Cargo.toml" "${flags[@]}"
    cargo test --offline --locked --manifest-path "$c/Cargo.toml" "${flags[@]}" -- --test-threads=1
    rustc --edition=2024 -C opt-level="$opt" "$p/trace.rs" --extern node115_bulk_path_tree="$c/target/$profile/libnode115_bulk_path_tree.rlib" -o "$d/trace"
    "$d/trace" > "$d/$profile"
done
python3 -B "$p/replay.py" "$d/debug" "$d/release"
cat "$d/debug"
