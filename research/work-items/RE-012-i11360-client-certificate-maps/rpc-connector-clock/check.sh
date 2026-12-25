#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/connectclock
mkdir -p "$b"
echo 'RE-012 #11360 Linux x86-64 node #115'
sha256sum artifacts/node/115/hl-node
rustc --version
python3 -c 'import sys,capstone; print(sys.version.split()[0],capstone.__version__)'
readelf --version | head -1
readelf -Wr artifacts/node/115/hl-node | grep '064e1248 .*clock_gettime@GLIBC_2.17'
rustc --edition=2021 -O "$q/deadline.rs" -o "$b/model"
python3 -B "$q/sample.py" "$b/model" >"$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
awk '{print ($6=="-"?"selected":"injected"),(NF==14?"ready":$11)}' "$b/rows" | sort | uniq -c
sed 's/Duration::new(second, nanos)/Duration::new(2, 333)/' "$q/deadline.rs" >"$b/first.rs"
rustc --edition=2021 -O "$b/first.rs" -o "$b/first" -A unused_variables
cut -d' ' -f1-6 "$b/rows" | "$b/first" >"$b/wrong"
cut -d' ' -f7- "$b/rows" >"$b/expected"
paste "$b/expected" "$b/wrong" | awk -F '\t' '$1!=$2 {n++} END{print "first-clock mutant mismatches",n; exit !n}'
