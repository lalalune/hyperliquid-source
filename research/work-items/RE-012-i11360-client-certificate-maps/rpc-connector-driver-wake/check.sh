#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/$(basename "$q")
mkdir -p "$b"
echo 'RE-012 #11360 Linux x86-64 node #115'
sha256sum artifacts/node/115/hl-node
rustc --version
python3 -c 'import sys,capstone; print(sys.version.split()[0],capstone.__version__)'
readelf --version | head -1
readelf -Wr artifacts/node/115/hl-node | grep -E '^0+(64dffc0|64e2310|64dffc8|64df6a0) '
rustc --edition=2021 -O "$q/model.rs" -o "$b/model"
python3 -B "$q/wake.py" "$b/model" >"$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
awk '{print $5}' "$b/rows" | sort | uniq -c
cut -d' ' -f5- "$b/rows" >"$b/expected"
for mutation in 's/-11 | 0[.][.]/-12 | 0../' 's/rc >= 0/rc >= 8/' 's/-11 =>/-4 =>/'; do
    sed "$mutation" "$q/model.rs" >"$b/wrong.rs"
    rustc --edition=2021 -O "$b/wrong.rs" -o "$b/wrong"
    cut -d' ' -f1-4 "$b/rows" | "$b/wrong" >"$b/result"
    paste "$b/expected" "$b/result" | awk -F '\t' -v label="$mutation" '$1!=$2 {n++} END{print label,"mismatches",n; exit !n}'
done
