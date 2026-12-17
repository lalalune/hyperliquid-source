#!/bin/bash
set -euo pipefail
d=$(dirname "$0")
b=$(dirname "$d")
s=src/node115-nonce-key-decode
t=artifacts/node/115/hl-node
echo "RE-010 #3914 Linux x86-64 #115 bash $d/replay.sh"
rustc +1.95.0 -V
python3 -V
python3 -c 'import capstone; print(capstone.__version__)'
objdump -v | sed -n '1p'
python3 -B "$b/verify.py"
python3 -B research/work-items/RE-014-node115-json-string-scanner/verify.py --target "$t"
objdump -Mintel -d --start-address=0x1e3e180 --stop-address=0x1e3e2a3 "$t" | cut -d'<' -f1 | sed 's/ *$//'
readelf -rW "$t" | grep '00000000064e08f8 '
opts=(--locked --offline --manifest-path "$s/Cargo.toml")
cargo +1.95.0 test -q "${opts[@]}"
cargo +1.95.0 test -q "${opts[@]}" --features quoted
cargo +1.95.0 test -q "${opts[@]}" --features quoted --release
cargo +1.95.0 clippy -q "${opts[@]}" --features quoted --all-targets -- -D warnings
cargo +1.95.0 build -q "${opts[@]}" --features quoted --release
r=$s/target/release
rustc +1.95.0 --edition 2021 "$d/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/quoted-probe
work/quoted-probe > work/quoted-results
python3 - "$b/records.json" <<'PY'
import json, sys
# Parent verifier has just checked each record against authenticated ELF bytes.
rows = {int(a,16): bytes.fromhex(h) for w in json.load(open(sys.argv[1]))["windows"] for a,h,_ in w["rows"]}
mask = int.from_bytes(rows[0x1e3e1a8][2:], "little")
quote = rows[0x1e3e1f4][-1]
eof = int.from_bytes(rows[0x1e3e1dc][-4:], "little")
actual = [tuple(map(int,line.split())) for line in open("work/quoted-results")]
assert len(actual) == 256
for bits, q, errors in [(mask,quote,0),(mask ^ 512,quote,1),(mask,quote+1,2)]:
    expected = [(i,1,eof) if bits >> i & 1 else (i,1,4) if i == q else (i,0,0) for i in range(256)]
    mismatch = [i for i in range(256) if actual[i] != expected[i]]
    print(hex(bits), q, "mismatching lead bytes", mismatch)
    assert len(mismatch) == errors
PY
