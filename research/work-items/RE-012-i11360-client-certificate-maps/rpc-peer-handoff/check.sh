#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/handoff
mkdir -p "$b"
prior=$q/../rpc-peer-refill
(cd "$prior" && sha256sum -c MANIFEST.sha256)
bash "$prior/check.sh" | diff -u "$prior/offline.log" -
readelf --version | head -1
readelf -Wr artifacts/node/115/hl-node | grep '064df508 .*memcpy@GLIBC_2.14'
rustc --version
python3 -c 'import sys,capstone; print(sys.version.split()[0],capstone.__version__)'
rustc --edition=2021 -O "$q/handoff.rs" -o "$b/model"
python3 -B "$q/handoff.py" work/i11360/refill/model "$b/model" >"$b/rows" 2>"$b/native" || { tail -18 "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
echo "RE-012 #115 handoff rows $(wc -l < "$b/rows") matched"
sed 's/\[state as u8, split as u8, 1\]/[split as u8, state as u8, 1]/' "$q/handoff.rs" > "$b/mutant.rs"
rustc --edition=2021 -O "$b/mutant.rs" -o "$b/mutant"
if python3 -B "$q/handoff.py" work/i11360/refill/model "$b/mutant" >"$b/rejected" 2>"$b/error"; then exit 1; fi
cmp "$b/rows" "$b/rejected"
grep -Fx 'ValueError: Rust differential' "$b/error"
echo 'Exchanged greeting flags rejected on identical target rows'
