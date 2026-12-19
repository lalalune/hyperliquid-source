#!/bin/bash
set -euo pipefail
out=${1:?fresh build directory under work}
p=research/work-items
mkdir "$out"
cp -r "$p/RE-011-node115-evm-block-node-176cc20/harness" "$out/model"
cp "$p/RE-011-evm-tx-collect-1768fe0/transactions.rs" "$out/model/rethp/src/lib.rs"
cp "$p/RE-011-evm-archive-row-drop-230e6e0/roots.rs" "$out/model/src/main.rs"
cargo +1.95.0 rustc --offline --release --locked -j4 --manifest-path "$out/model/Cargo.toml" --target-dir "$out/target" -- -Csave-temps -Ccodegen-units=8 -Cllvm-args=-inline-cold-callsite-threshold=80
mkdir "$out/objects"
cp "$out"/target/release/deps/evm_block_node_176cc20-*.evm_block_node_176cc20.*rcgu.o "$out/objects/"
