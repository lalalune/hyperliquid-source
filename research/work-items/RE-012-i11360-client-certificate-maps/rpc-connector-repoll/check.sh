#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/repoll
mkdir -p "$b"
echo 'RE-012 #11360 Linux x86-64 node #115'
sha256sum artifacts/node/115/hl-node
rustc --version
python3 -c 'import sys,capstone; print(sys.version.split()[0],capstone.__version__)'
readelf --version | head -1
readelf -Wr artifacts/node/115/hl-node | grep -E '^0+(64e1358|64e14d8|64e14e0) '
rustc --edition=2021 -O "$q/model.rs" -o "$b/model"
python3 -B "$q/repoll.py" "$b/model" >"$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
awk '{print $6,$14}' "$b/rows" | sort | uniq -c
cut -d' ' -f7- "$b/rows" >"$b/expected"
for mutation in 's/socket_error == 0/socket_error == 0 || socket_error == 115/' 's/task += 16/task += 0/' 's/remaining != 0/remaining >= 0/'; do
    sed "$mutation" "$q/model.rs" >"$b/wrong.rs"
    rustc --edition=2021 -O "$b/wrong.rs" -o "$b/wrong"
    cut -d' ' -f1-6 "$b/rows" | "$b/wrong" >"$b/result"
    paste "$b/expected" "$b/result" | awk -F '\t' -v label="$mutation" '$1!=$2 {n++} END{print label,"mismatches",n; exit !n}'
done
