#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/errno
mkdir -p "$b"
echo 'RE-012 #11360 Linux x86-64 node #115'
sha256sum artifacts/node/115/hl-node
rustc --version
python3 -c 'import sys,capstone; print(sys.version.split()[0],capstone.__version__)'
readelf --version | head -1
readelf -Wr artifacts/node/115/hl-node | grep -E '^0+(64dffc8|64dfe78|64e14d0|64e00b8|64df480|649e4d8|64df508) '
rustc --edition=2021 -O "$q/model.rs" -o "$b/model"
python3 -B "$q/outcome.py" "$b/model" >"$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
awk '{print $4,$7}' "$b/rows" | sort | uniq -c
cut -d' ' -f4- "$b/rows" >"$b/expected"
for mutation in 's/errno ==/errno % 256 ==/' 's/115/114/' 's/,close37//'; do
    sed "$mutation" "$q/model.rs" >"$b/wrong.rs"
    rustc --edition=2021 -O "$b/wrong.rs" -o "$b/wrong"
    cut -d' ' -f1-3 "$b/rows" | "$b/wrong" >"$b/result"
    paste "$b/expected" "$b/result" | awk -F '\t' -v label="$mutation" '$1!=$2 {n++} END{print label,"mismatches",n; exit !n}'
done
