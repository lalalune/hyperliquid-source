set -eu
e=$(dirname "$0")
w=$1
mkdir -p "$w"
for variant in narrow wide; do
    python3 "$e/compare.py" "$w" "$variant" >"$w/$variant.log"
    rustc --edition 2021 -O --test --cfg "$variant" "$e/start.rs" -o "$w/cases"
    "$w/cases" --test-threads 1 --nocapture
done
