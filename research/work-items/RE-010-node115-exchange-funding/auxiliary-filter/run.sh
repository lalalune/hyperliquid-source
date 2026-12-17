set -euo pipefail
p=$(dirname "$0")
s=src/node115-funding-read-reset
w=work/i3919/auxiliary-filter
mkdir -p "$w"
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
echo 'RE-010 #3919 Linux x86-64 #115'
rustc -Vv
python3 -V
objdump --version | head -1
sha256sum "$b" "$s"/{*.rs,Cargo.*} "$p"/{filter.py,compare.rs,../read-frontier/probe.py} src/node115-funding-rate/lib.rs tools/{bole_rate115,funding_rate115}.py research/work-items/RE-010-node115-exchange-transitions/periodic.py
readelf -rW "$b" | grep -E '^00000000064df(568|508) '
for span in 54b775d:54b7770 2be098d:2be09a0 54b78d6:54b7a0d 2be0b06:2be0c3d 5346dd0:5346e17 5b89b80:5b89c47 22c06b0:22c06ff 543ee50:543ef7d 294c650:294c77d 4dd9ad0:4dd9bca 2dc3de0:2dc3ee9; do
 objdump -wd -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$b" | sed -n '/^ /p' | sed 's/ *<.*//;s/[[:space:]]*$//'
done
python3 -B "$p/filter.py" > "$w/raw"
cat "$w/raw"
grep '^[0-9]' "$w/raw" > "$w/target"
sed 's/ |.*//' "$w/target" > "$w/input"
test "$(wc -l < "$w/input")" = 280
for mode in debug release; do
 flags=()
 opt=0; if [[ $mode == release ]]; then opt=3; fi
 if [[ $mode == release ]]; then flags+=(--release); fi
 cargo test --quiet --locked --offline --manifest-path "$s/Cargo.toml" --target-dir "$w" "${flags[@]}" | grep 'test result' | cut -d';' -f1-6 | sed 's/ finished in .*//'
 cargo build --quiet --locked --offline --manifest-path "$s/Cargo.toml" --target-dir "$w" "${flags[@]}"
 rustc --edition=2024 -Copt-level=$opt "$p/compare.rs" -L dependency="$w/$mode/deps" --extern node115_funding_read_reset="$w/$mode/libnode115_funding_read_reset.rlib" --extern node115_funding_rate="$(echo "$w/$mode"/deps/libnode115_funding_rate-*.rlib)" -o "$w/check"
 "$w/check" < "$w/input" > "$w/$mode.txt"
 cmp "$w/target" "$w/$mode.txt"
done
sha256sum "$w"/{target,debug.txt,release.txt}
