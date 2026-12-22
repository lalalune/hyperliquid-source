#!/bin/bash
set -euo pipefail
d=research/work-items/RE-011-node115-i3922-a
w=work/i3922-a
mkdir -p "$w"
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
python3 -B "$d/oracle.py" > "$w/oracle.tsv"
awk -F '\t' '{print $1,$8,$9}' "$w/oracle.tsv" > "$w/target"
cut -f1-7 "$w/oracle.tsv" > "$w/input"
cargo +1.95.0 build --locked --offline -j2 --manifest-path "$d/Cargo.toml" --target-dir "$w"
"$w/debug/compare" < "$w/input" > "$w/rust"
diff -u "$w/target" "$w/rust"
diff -u "$d/results.log" "$w/target"
cat "$w/rust"
