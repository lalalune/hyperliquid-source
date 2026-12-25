#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
export RUSTFLAGS="--remap-path-prefix=$PWD/src/node-runtime/vendor/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
args=(--manifest-path src/node115-risk-question-sets/Cargo.toml --locked --offline --release --target-dir work/r470-map -j2)
rustc +1.95.0 -Vv
cargo +1.95.0 rustc "${args[@]}" --bin risk_question_sets -- -C save-temps -Cllvm-args=-import-instr-limit=70
cargo +1.95.0 test "${args[@]}" -- --test-threads=1 >work/r470-tests.log
grep '^test ' work/r470-tests.log | sed 's/; finished in .*//'
python3 -B "$p/prove.py"
