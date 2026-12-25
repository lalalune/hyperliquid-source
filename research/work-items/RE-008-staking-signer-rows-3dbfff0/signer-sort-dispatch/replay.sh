#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
base=$(dirname "$p")
d=$(mktemp -d work/signer-sort.XXXXXX)
echo 'RE-008 #3928 Linux x86-64 #115'
rustc -Vv
objdump --version | head -1
python3 -V
sha256sum "$base"/{bridge,probe,bounds}.rs
for run in a b; do
  mkdir "$d/$run"
  cp "$base"/{bridge,probe}.rs "$d/$run"
  (
    cd "$d/$run"
    rustc --edition=2024 -O -Coverflow-checks=yes --crate-type=rlib bridge.rs
    rustc --edition=2024 --crate-name=p -O -Coverflow-checks=yes -Ccodegen-units=16 -Crelocation-model=pic -Cllvm-args=-import-instr-limit=100 probe.rs --crate-type=cdylib -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-threads=2 --extern bridge=libbridge.rlib
  )
  python3 -B "${1:-$p/check.py}" "$d/$run" >"$d/$run.log"
done
cmp "$d/a.log" "$d/b.log"
cat "$d/a.log"
echo 'two fresh object comparisons identical'
cat "$base/bridge.rs" > "$d/test.rs"
sed -n '/^#\[unsafe(no_mangle)\]/,/^}$/p' "$base/probe.rs" | sed '/^pub fn other/,$d' | sed '$d' >> "$d/test.rs"
cat "$base/bounds.rs" >> "$d/test.rs"
rustc --edition=2024 -O -Coverflow-checks=yes "$d/test.rs" -o "$d/test"
"$d/test"
