#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-001-node115-l1-fee-tracker
out=work/l1-fee-addrmod
mkdir -p "$out"
python3 - "$p/build.sh" > "$out/build.sh" <<'PY'
from pathlib import Path
import sys
s = Path(sys.argv[1]).read_text()
s = s.replace('out=work/l1-fee-$model','out=work/l1-fee-addrmod')
s = s.replace('    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=', '    jobs=4\n    if [ "$run" = first ]; then jobs=1; fi\n    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=')
s = s.replace('-j4', '-j"$jobs"')
anchor = '    cargo +1.95.0 update'
assert s.count(anchor)==1
print(s.replace(anchor,r"""    cp -r ../../../../src/node-runtime/vendor/rmp-serde-1.3.0 ../rmp-serde
    sed -i 's|../../../../src/node-runtime/vendor/rmp-serde-1.3.0|../rmp-serde|' Cargo.toml
    cat >>../rmp-serde/src/decode.rs <<'RUST'

/// Probe only. Keep both error drop addresses available in this module's generic code.
#[inline(never)]
pub fn observe_drops<T>(value: &T) {
    std::hint::black_box(value);
    std::hint::black_box(std::ptr::drop_in_place::<Error> as unsafe fn(*mut Error));
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
}
RUST
    sed -i '/^pub fn exercise_all(b: /a\    rmp_serde::decode::observe_drops(\&b);' l/src/lib.rs
""" + anchor))
PY
bash "$out/build.sh" rates
