set -euo pipefail
p=$(dirname "$0")
w=$1
mkdir -p "$w"
sed 's|^p=.*|p='"$p"'|; /python3 .*check.py/d' "$p/../start-heap/run.sh" >"$w-run.sh"
bash "$w-run.sh" "$w"
python3 "$p/../start-heap/check.py" "$w" >"$w/trace.log"
python3 "$p/entry.py" "$w" >>"$w/trace.log"
for v in narrow wide; do
    d=$w/$v
    mkdir -p "$d/mutant"
    cp "$d"/{joined,cases}.rs "$d/mutant/"
    sed 's/q.len() >= 64/q.len() >= 65/' "$d/tree.rs" >"$d/mutant/tree.rs"
    rustc --edition 2021 -O --cfg "$v" -Coverflow-checks=y -Ccodegen-units=16 \
        --test "$d/mutant/joined.rs" -L dependency="$w/cargo/release/deps" \
        --extern node115_twap_advance="$w/cargo/release/libnode115_twap_advance.rlib" -o "$d/bad"
    if "$d/bad" --exact start_across_promotion >"$d/rejection" 2>&1; then exit 1; fi
    grep 'test start_across_promotion ... FAILED' "$d/rejection"
    grep 'explicit panic' "$d/rejection"
done
