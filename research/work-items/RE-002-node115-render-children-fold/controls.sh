#!/bin/bash
# Negative controls: one source change each to a copy of the harness, then the census comparison of both folds.
# Usage: controls.sh [OUT]
set -euo pipefail
p=$(realpath "$(dirname "$0")"); root=$(realpath "$p/../../.."); out=$(realpath -m "${1:-$root/work/render-children-fold-controls}")
run() {
    name=$1; shift
    rm -rf "$out/$name"; mkdir -p "$out/$name"; cp -r "$p/harness" "$out/$name/harness"
    for e in "$@"; do sed -i "$e" "$out/$name/harness/src/render.rs"; done
    CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out/$name/t RUSTFLAGS="-C save-temps" cargo +1.95.0 build --quiet --release --offline --locked --manifest-path "$out/$name/harness/Cargo.toml"
    sizes=$(nm -S "$out/$name/t/release/node115_order_modify_events" | grep 'into_iter.*4fold' | awk '{printf "%d ", strtonum("0x" $2)}')
    verdict=$(cd "$root" && python3 -B - "$p" "$out/$name/t" <<'EOF'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("census", sys.argv[1] + "/census.py")
c = importlib.util.module_from_spec(spec); spec.loader.exec_module(c)
try:
    c.extract(sys.argv[2]); print("both folds match")
except ValueError as e:
    print("no match:", e)
EOF
)
    echo "$name: fold sizes $sizes| $verdict"
}
run committed
run entry-time-first 's/^    pub order: Order<usize>,$/    pub time: Time,\n    pub order: Order<usize>,/' '0,/^    pub time: Time,$/!{/^    pub time: Time,$/d}'
run legs-u8-32 's/pub legs: Vec<\[u64; 4\]>/pub legs: Vec<[u8; 32]>/'
run trigger-legs-first 's/pub struct TriggerInfo { pub user: \[u8; 20\], pub word: u64, pub legs: Vec<\[u64; 4\]> }/pub struct TriggerInfo { pub legs: Vec<[u64; 4]>, pub word: u64, pub user: [u8; 20] }/'
