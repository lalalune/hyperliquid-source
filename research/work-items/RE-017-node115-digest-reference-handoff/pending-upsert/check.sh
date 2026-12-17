set -eu
p=$(dirname "$0")
rustc -V
cargo -V
python3 -V
readelf --version | head -1
for task in raw-pending-time-replace raw-map-{insert-transitions,contiguous-search,wrapped-lookup,ring-insert,ring-materialize,tree-search,leaf-insert,first-tree-insert,builder-growth,duplicate-runs}; do
 python3 -B "$p/../../RE-017-node115-$task/verify.py"
done
python3 -B "$p/verify.py"
cd src/node115-digest-reference-handoff
cargo test --offline --locked
cargo test --offline --locked --release
cargo clippy --offline --locked --all-targets -- -D warnings
