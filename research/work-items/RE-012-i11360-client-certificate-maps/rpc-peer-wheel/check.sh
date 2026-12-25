#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/peer-wheel
mkdir -p "$b"
(cd "$q/../rpc-peer-ticks" && sha256sum -c MANIFEST.sha256)
rustc --version
rustc -O --edition=2021 "$q/wheel.rs" -o "$b/wheel"
python3 -B "$q/wheel.py" "$b/wheel" >"$b/rows" 2>"$b/native" || { tail "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
echo 'RE-012 #115 51 Rust classifications agree with interpreted wheel and 3 corruption branches reached'
