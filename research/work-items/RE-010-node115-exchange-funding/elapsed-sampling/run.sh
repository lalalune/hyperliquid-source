set -euo pipefail
p=$(dirname "$0")
s=src/node115-funding-read-reset
w=work/i3919/elapsed-sampling
mkdir -p "$w"
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
echo 'RE-010 #3919 Linux x86-64 #115'
rustc -Vv
python3 -V
objdump --version | head -1
date=src/node115-packed-date-difference
sha256sum "$b" "$s"/{*.rs,Cargo.*} "$date"/{Cargo.*,src/lib.rs} "$p"/{gate.py,compare.rs,../read-frontier/probe.py} src/node115-funding-rate/lib.rs tools/{bole_rate115,funding_rate115}.py research/work-items/RE-010-node115-exchange-transitions/periodic.py
readelf -rW "$b" | grep '^00000000064e0fc0 '
for span in 54b7815:54b78d6 2be0a45:2be0b06 162a290:162a42b; do
 objdump -wd -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$b" | sed -n '/^ /p' | sed 's/ *<.*//;s/[[:space:]]*$//'
done
for span in 458d50:458d58 459010:459018 46bcaa:46be3a; do
 objdump -s --start-address=0x${span%:*} --stop-address=0x${span#*:} "$b" | grep '^ ' | sed 's: *$::'
done
python3 -B "$p/gate.py" > "$w/raw"
cat "$w/raw"
grep '^[0-9]' "$w/raw" > "$w/target"
cut -d' ' -f1-7 "$w/target" > "$w/input"
wc -l "$w/input"
for mode in debug release; do
 flags=()
 opt=0
 if [[ $mode == release ]]; then flags+=(--release); opt=3; fi
 for c in "$date" "$s"; do
   args=(--quiet --locked --offline --manifest-path "$c/Cargo.toml" --target-dir "$w" "${flags[@]}")
   cargo test --lib "${args[@]}" | grep 'test result' | cut -d';' -f1-6 | sed 's/ finished in .*//'
   cargo build --lib "${args[@]}"
 done
 rustc --edition=2024 -Copt-level=$opt "$p/compare.rs" -L dependency="$w/$mode/deps" --extern node115_funding_read_reset="$w/$mode/libnode115_funding_read_reset.rlib" --extern node115_packed_date_difference="$w/$mode/libnode115_packed_date_difference.rlib" -o "$w/check"
 "$w/check" < "$w/input" > "$w/$mode.txt"
 cmp "$w/target" "$w/$mode.txt"
done
sha256sum "$w"/{target,debug.txt,release.txt}
