#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
dir=work/referral-time
for build in a b; do
    d="$dir/$build/harness"
    mkdir -p "$d"
    cp -r research/work-items/RE-004-node115-fee-day-parent-owned-rmp/harness/. "$d"
    python3 - "$d" "$p" <<'PY'
import sys
from pathlib import Path
d, p = map(Path, sys.argv[1:])
for crate in ['ftypes', 'tracker']:
    f = d / crate / 'src/lib.rs'
    text = f.read_text()
    if crate == 'ftypes':
        start = text.rindex('    #[derive', 0, text.index('    pub struct Time('))
        end = text.index('\n', text.index('    pub struct Time('))
        text = text[:start] + (p / 'timed.rs').read_text() + text[end:]
    mark = '    let lt = '
    assert text.count(mark) == 1
    f.write_text(text.replace(mark, '''    let tm = std::hint::black_box(vip::Timed { t: vip::Time(d0) });
    let n = n + ser_rmp_named(&tm).len() + ser_rmp_compact(&tm).len() + ser_rmp_owned(&tm).len();
''' + mark))
PY
    RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --offline --locked -j4 \
        --manifest-path "$d/Cargo.toml" --target-dir "$dir/$build/out"
done
