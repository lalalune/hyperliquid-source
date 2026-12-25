#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/sockaddr
mkdir -p "$b"
echo 'RE-012 #11360 Linux x86-64 node #115'
sha256sum artifacts/node/115/hl-node
rustc --version
python3 -c 'import sys,capstone; print(sys.version.split()[0],capstone.__version__)'
readelf --version | head -1
readelf -Wr artifacts/node/115/hl-node | grep -E '064e7788 .*475b2e0|064e14d0 .*connect@|064e8a10 .*socket@'
rustc --edition=2021 -O "$q/endpoint.rs" -o "$b/model"
python3 -B "$q/address.py" "$b/model" >"$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
awk '{print $5,substr($10,5,4)}' "$b/rows" | sort | uniq -c
cut -d' ' -f6- "$b/rows" >"$b/expected"
for mutation in 's/to_be_bytes/to_le_bytes/' 's/4001,/4002,/'; do
    sed "$mutation" "$q/endpoint.rs" >"$b/wrong.rs"
    rustc --edition=2021 -O "$b/wrong.rs" -o "$b/wrong"
    cut -d' ' -f1-5 "$b/rows" | "$b/wrong" >"$b/result"
    paste "$b/expected" "$b/result" | awk -F '\t' -v label="$mutation" '$1!=$2 {n++} END{print label,"mismatches",n; exit !n}'
done
