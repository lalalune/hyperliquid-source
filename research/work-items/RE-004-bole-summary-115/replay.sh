#!/usr/bin/env bash
# Build twice from clean target directories, run the Rust tests, then compare with the ELF as data.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir -p work
out=$(mktemp -d "$PWD/work/bole-summary.XXXXXXXX")
trap 'rm -rf "$out"' EXIT
rustc +1.95.0 -vV | grep -E '^(rustc|host|LLVM)'
python3 -c 'import sys, capstone, elftools; print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
export CARGO_INCREMENTAL=0 RUSTFLAGS="-Cllvm-args=-import-instr-limit=70"
for pass in first second; do
    (cd "$p/harness" && cargo +1.95.0 rustc -q --offline --locked -j4 -p top --release --target-dir "$out/$pass" -- -C save-temps)
done
(cd "$p/harness" && cargo +1.95.0 test -q --offline --locked -j4 -p bole --lib --target-dir "$out/tests" -- --test-threads=1 | sed 's/finished in .*//')
python3 -B "$p/verify.py" "$out/first/release/deps" "$out/second/release/deps" "$@"
