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
readelf -Wr artifacts/node/115/hl-node | grep -E '^0+(64e12c0|64dfe78|64dfe30|64dfe40|64e1358) '
rustc --edition=2021 -O "$q/model.rs" -o "$b/model"
python3 -B "$q/expiry.py" "$b/model" >"$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
awk '{print $8}' "$b/rows" | sort | uniq -c
cut -d' ' -f8- "$b/rows" >"$b/expected"
for mutation in 's/len == 16/len >= 16/' 's/fd != u32::MAX as i64/fd >= 0/' 's/errno << 32/errno << 31/'; do
    sed "$mutation" "$q/model.rs" >"$b/wrong.rs"
    rustc --edition=2021 -O "$b/wrong.rs" -o "$b/wrong"
    cut -d' ' -f1-7 "$b/rows" | "$b/wrong" >"$b/result"
    paste "$b/expected" "$b/result" | awk -F '\t' -v label="$mutation" '$1!=$2 {n++} END{print label,"mismatches",n; exit !n}'
done
