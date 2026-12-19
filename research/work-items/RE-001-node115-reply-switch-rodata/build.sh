#!/bin/bash
set -euo pipefail
p=research/work-items/RE-010-i3912-action-reply-converters
out=$(realpath -m "$1")
python3 -B "$p/build.py" "$out" > "$out.log" 2>&1
cd "$out/RE-015-node115-action-error-describe/harness"
RUSTFLAGS="-C link-arg=-Wl,--emit-relocs -C save-temps" cargo +1.95.0 build --release --offline --locked -j4 --target-dir "$out/reply/x86_64-unknown-linux-gnu" >"$out/save.log" 2>&1
