#!/bin/bash
set -euo pipefail
s=src/node115-hip3-disabled-record
p=research/work-items/RE-007-node115-hip3-record-source
b=artifacts/node/115/hl-node
d=$p/native-prefix
mkdir -p work/i3920
rustc -Vv
python3 -V
objdump --version | sed -n '1p'
python3 "$p/verify.py"
readelf -wf "$b" | grep -E 'pc=000000000(2bc06a0|1628bc0|162a760)'
for pair in 2bc06a0:2bc08f9 1628bc0:1628c03 162a760:162a793; do
    objdump -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b"
done
python3 - <<'PY'
from pathlib import Path
import datetime
data = Path("artifacts/node/115/hl-node").read_bytes()
table = data[0x46bfcb:0x46bfcb+733]
for i in range(2,733):
    year = 2000 + i%2
    day = datetime.date(year,1,1)+datetime.timedelta(days=i//2-1)
    packed = i+table[i]
    assert (packed>>6,(packed>>1)&31)==(day.month,day.day)
print("731 target ordinal entries agree with Gregorian month/day")
PY
for dir in a b; do
    cargo build --offline --release --locked --manifest-path "$s/Cargo.toml" --target-dir work/i3920/$dir
    sha256sum work/i3920/$dir/release/libnode115_hip3_disabled_record.rlib
done
cmp work/i3920/{a,b}/release/libnode115_hip3_disabled_record.rlib
cargo test --release --offline --locked --manifest-path "$s/Cargo.toml" --target-dir work/i3920/a
cargo clippy --offline --locked --all-targets --manifest-path "$s/Cargo.toml" --target-dir work/i3920/a -- -D warnings
cargo fmt --manifest-path "$s/Cargo.toml" -- --check
