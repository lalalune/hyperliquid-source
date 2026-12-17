set -euo pipefail
p=$(dirname "$0")
s=src/node115-funding-read-reset
w=work/i3919/distribution
mkdir -p "$w"
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
echo 'RE-010 #3919 Linux x86-64 #115'
rustc -Vv
python3 -V
objdump --version | head -1
sha256sum "$b" "$p"/../read-frontier/probe.py "$p"/{probe.py,compare.rs} "$s"/{lib.rs,producer.rs,Cargo.lock} src/node115-funding-rate/lib.rs tools/{bole_rate115,funding_rate115}.py research/work-items/RE-010-node115-exchange-transitions/periodic.py
readelf -rW "$b" | grep -E '^000000000(64e78a8|64df4a0|64e7898) '
for span in 2bdfda9:2be01b4; do
 objdump -wd -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$b" | sed -n '/^ /p' | sed 's/ *<.*//;s/[[:space:]]*$//'
done
python3 -B "$p/probe.py" > "$w/raw"
cat "$w/raw"
grep '^[0-9]' "$w/raw" > "$w/target"
grep '^[0-9]' "$w/raw" | cut -d' ' -f1,2,3 > "$w/input"
test "$(wc -l < "$w/input")" = 27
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
prior=$(dirname "$p")/read-frontier
bash "$prior/run.sh" > "$w/prior"
sed "s/^18bb5878408c4ab4622220f3f3069b2c47684d0c7f3c211c12401d8e0d6fb483  src\/node115-funding-read-reset\/lib.rs$/$(sha256sum "$s/lib.rs" | cut -d' ' -f1)  src\/node115-funding-read-reset\/lib.rs/" "$prior/offline.log" | cmp - "$w/prior"
echo "read-frontier replay identical except recorded library digest"
