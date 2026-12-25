set -eu
p=$(dirname "$0")
d=work/root3927str
sha256sum src/hl-node/{src/main.rs,src/cli.rs,tests/root_eof.rs,tests/root_chain.rs,tests/top_level_key.rs}
bash "$p/../frontend-cross-options/test.sh"
rustc --edition=2024 -L dependency=work/runtime/debug/deps "@$d/extern" --test src/hl-node/tests/root_eof.rs --extern hl_node="$d/libhl_node.rlib" -o "$d/eof"
"$d/eof" --test-threads=1 --nocapture
