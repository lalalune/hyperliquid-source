#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
b=work/i11360/refill
mkdir -p "$b"
src=src/node-runtime/src/peer_sync/candidates.rs
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$src"
rustc --version
python3 -c 'import sys,capstone; print(sys.version.split()[0],capstone.__version__)'
cp "$q/model.rs" "$b/"
{
    echo 'impl NvStreamCandidates {'
    sed -n '/pub(super) fn is_exhausted/,/pub(super) fn add_validators/{ /fn add_validators/!p; }' "$src"
    echo '}'
    sed -n '/^pub fn shuffle_pop_peer/,$p' "$src"
} > "$b/methods.rs"
rustc -O --edition=2021 "$b/model.rs" -o "$b/model"
python3 -B "$q/refill.py" "$b/model" > "$b/rows" 2>"$b/native" || { tail -16 "$b/native"; exit 1; }
diff -u "$q/frames.log" "$b/rows"
diff -u "$q/native.txt" "$b/native"
echo "RE-012 #115 refill rows $(wc -l < "$b/rows") matched"
sed -i 's/roots.iter().copied()/roots.iter().rev().copied()/' "$b/methods.rs"
rustc -O --edition=2021 "$b/model.rs" -o "$b/mutant"
if python3 -B "$q/refill.py" "$b/mutant" > "$b/rejected" 2>"$b/error"; then exit 1; fi
cmp "$b/rows" "$b/rejected"
grep -Fx 'ValueError: Rust differential' "$b/error"
echo 'Reversed snapshot rejected on identical target rows'
