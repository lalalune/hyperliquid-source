set -euo pipefail
p=$(dirname "$0")
s=src/node115-funding-read-reset
w=work/i3919/paired
mkdir -p "$w"
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
echo 'RE-010 #3919 Linux x86-64 #115'
rustc -Vv
python3 -V
objdump --version | head -1
sha256sum "$b" "$p"/../read-frontier/probe.py "$p"/{check.py,compare.rs,../tree-distribution/probe.py} "$s"/{lib.rs,producer.rs,Cargo.lock} src/node115-funding-rate/lib.rs tools/{bole_rate115,funding_rate115}.py research/work-items/RE-010-node115-exchange-transitions/periodic.py
readelf -rW "$b" | grep -E '^000000000(64e78a8|64df4a0|64e7898|64e4ea8) '
for span in 2bdfbb8:2bdfc0c 2bdfda9:2bdfeaa; do
 objdump -wd -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$b" | sed -n '/^ /p' | sed 's/ *<.*//;s/[[:space:]]*$//'
done
python3 -B "$p/check.py" > "$w/raw"
cat "$w/raw"
grep '^[0-9]' "$w/raw" > "$w/target"
grep '^[0-9]' "$w/raw" | cut -d' ' -f1,2,3 > "$w/input"
test "$(wc -l < "$w/input")" = 14
for mode in debug release; do
 flags=()
 if [[ $mode == release ]]; then flags+=(--release); fi
 cargo test --quiet --locked --offline --manifest-path "$s/Cargo.toml" --target-dir "$w" "${flags[@]}" | grep 'test result' | cut -d';' -f1-6 | sed 's/ finished in .*//'
 cargo build --quiet --locked --offline --manifest-path "$s/Cargo.toml" --target-dir "$w" "${flags[@]}"
 rustc --edition=2024 "$p/compare.rs" -L dependency="$w/$mode/deps" --extern node115_funding_read_reset="$w/$mode/libnode115_funding_read_reset.rlib" --extern node115_funding_rate="$(echo "$w/$mode"/deps/libnode115_funding_rate-*.rlib)" -o "$w/check"
 "$w/check" < "$w/input" > "$w/$mode.txt"
 cmp "$w/target" "$w/$mode.txt"
done
sha256sum "$w"/{target,debug.txt,release.txt}
prior=$(dirname "$p")/tree-distribution
bash "$prior/run.sh" > "$w/prior"
sed "s/^bf78ce66b54f44a4c5d7a10cfd6e2c4f98853f2a3afc2d932a13c74fdfdb3b06 /$(sha256sum "$s/lib.rs" | cut -d' ' -f1) /" "$prior/offline.log" | cmp - "$w/prior"
echo "tree-distribution replay identical except recorded library digest"
