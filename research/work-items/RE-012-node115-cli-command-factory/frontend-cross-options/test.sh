set -eu
p=$(dirname "$0")
sha256sum src/hl-node/tests/cross_options.rs
bash "$p/../frontend-root-occurrences/test.sh"
d=work/root3927str
rustc --edition=2024 -L dependency=work/runtime/debug/deps "@$d/extern" --test src/hl-node/tests/cross_options.rs --extern hl_node="$d/libhl_node.rlib" -o "$d/cross"
"$d/cross" --test-threads=1
