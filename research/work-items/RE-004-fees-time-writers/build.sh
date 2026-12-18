#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
dir=work/fees-time
for build in a b; do
    d="$dir/$build/harness"
    mkdir -p "$d"
    cp -r research/work-items/RE-004-node115-fee-day-parent-owned-rmp/harness/. "$d"
    python3 - "$d" "$p" <<'PY'
from pathlib import Path
import sys
d, p = map(Path, sys.argv[1:])
main = d / 'src/main.rs'
root = main.read_text().replace('tracker::run()', 'tracker::run() + run()')
text = (d / 'ftypes/src/lib.rs').read_text()
text = text[text.index('use serde::Serialize;'):]
start = text.rindex('    #[derive', 0, text.index('    pub struct Time('))
end = text.index('\n', text.index('    pub struct Time('))
text = text[:start] + (p / 'writers.rs').read_text() + text[end:]
mark = '    let lt = '
assert text.count(mark) == 1
text = text.replace(mark, '''    let other = vip::OtherTime(d0);
    let n = n + ser_rmp_named(&other).len() + ser_rmp_compact(&other).len() + ser_rmp_owned(&other).len();
    let tm = std::hint::black_box(vip::Timed { t: vip::Time(d0) });
    let n = n + ser_rmp_named(&tm).len() + ser_rmp_compact(&tm).len() + ser_rmp_owned(&tm).len();
''' + mark)
main.write_text(root + '\n' + text + '\n' + (p / 'checks.rs').read_text())
PY
    RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --offline --locked -j4 \
        --manifest-path "$d/Cargo.toml" --target-dir "$dir/$build/out"
done
