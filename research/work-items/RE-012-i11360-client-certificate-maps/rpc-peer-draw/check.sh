#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/peer-draw
mkdir -p "$b"
(cd "$q/../rpc-peer-shuffle" && sha256sum -c MANIFEST.sha256)
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
rustc --version
python3 -c 'import sys,capstone; print(sys.version.split()[0],capstone.__version__)'
rustc -O --edition=2021 "$q/draw.rs" -o "$b/model"
python3 -B "$q/draw.py" "$b/model" > "$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
echo "Rust and #115 agree, $(wc -l < "$b/rows") rows replayed"
sed 's/(product as u64) < limit/(product as u64) <= limit/' "$q/draw.rs" > "$b/mutant.rs"
rustc -O --edition=2021 "$b/mutant.rs" -o "$b/mutant"
if python3 -B "$q/draw.py" "$b/mutant" >"$b/rejected" 2>"$b/error"; then exit 1; fi
cmp "$b/rows" "$b/rejected"
grep -Fx 'ValueError: Rust differential' "$b/error"
echo 'Inclusive cutoff mutant rejected on identical target rows'
