set -euo pipefail
q=$(dirname "$0")
w=work/i3919-stop
c=src/node115-funding-read-reset
b=artifacts/node/115/hl-node
mkdir -p "$w"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -V
cargo -V
python3 -V
objdump --version | head -1
sha256sum "$b" "$c"/{*.rs,Cargo.lock,tests/sample_stop.rs} "$q"/{compare.rs,replay.py,../paired-sampling/sample.py,../read-frontier/probe.py} tools/bole_rate115.py
for span in 54b74f4:54b7508 54b76c4:54b771f 54b7829:54b7866 2be071e:2be0732 2be08f4:2be094f 2be0a59:2be0a96; do
 objdump -wd -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$b" | sed -n '/^ /p' | sed 's/ *<.*//;s/[[:space:]]*$//'
done
python3 -B "$q/replay.py" | tee "$w/raw"
grep '^[0-9]' "$w/raw" > "$w/target"
test "$(wc -l < "$w/target")" = 256
for mode in debug release; do
 flags=()
 opt=0
 if [[ $mode == release ]]; then flags+=(--release); opt=3; fi
 args=(--offline --locked --manifest-path "$c/Cargo.toml" --target-dir "$w" "${flags[@]}")
 cargo test --quiet "${args[@]}" | grep 'test result' | sed 's/; finished in .*//'
 cargo build --quiet "${args[@]}"
 rustc --edition=2024 -Copt-level=$opt "$q/compare.rs" -L dependency="$w/$mode/deps" --extern node115_funding_read_reset="$w/$mode/libnode115_funding_read_reset.rlib" -o "$w/check"
 cut -d' ' -f1-10 "$w/target" | "$w/check" > "$w/$mode.txt"
 cmp "$w/target" "$w/$mode.txt"
done
sha256sum "$w"/{target,debug.txt,release.txt}
