#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/peer-shuffle
mkdir -p "$b"
(cd "$q/../rpc-peer-poll" && sha256sum -c MANIFEST.sha256)
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
rustc --version
python3 -c 'import sys,capstone; print(sys.version.split()[0],capstone.__version__)'
rustc -O --edition=2021 "$q/shuffle.rs" -o "$b/model"
python3 -B "$q/shuffle.py" "$b/model" > "$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
echo "Rust and #115 agree, $(wc -l < "$b/rows") rows replayed"
