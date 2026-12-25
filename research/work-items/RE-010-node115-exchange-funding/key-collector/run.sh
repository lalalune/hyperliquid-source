set -euo pipefail
p=$(dirname "$0")
w=${1:?fresh work directory}
mkdir -p "$w"
q=research/work-items/RE-010-i3919-exchange-begin-block-keyset-collect
s=src/node115-funding-read-reset
d=src/node115-packed-date-difference
rustc +1.95.0 -Vv
python3 -V
sha256sum "$q"/{verify.py,bindings.json,probe/Cargo.*,probe/*/{Cargo.toml,src/lib.rs}} "$p"/{*.py,../key-builders/offline.log,../auxiliary-set/{set.py,compare.rs},../read-frontier/probe.py,../elapsed-sampling/gate.py} src/node115-base/src/l1_map.rs "$s"/{Cargo.*,*.rs} "$d"/{Cargo.*,src/lib.rs} tools/{bole_rate115,funding_rate115}.py research/work-items/RE-010-node115-exchange-transitions/periodic.py
objdump -d artifacts/node/115/hl-node --start-address=0x63f0a50 --stop-address=0x63f0a56 | grep '_Unwind_Resume@plt>:'
python3 -B "$p/place.py" "$w"
python3 -B "$p/trace.py" | tee "$w/trace"
grep '^[02] ' "$w/trace" > "$w/target"
test "$(wc -l <"$w/target")" = 20
for c in "$d" "$s"; do
 cargo +1.95.0 test --quiet --offline --release --locked --manifest-path "$c/Cargo.toml" --target-dir "$w" | grep 'test result' | sed 's/ finished in .*//'
 cargo +1.95.0 build --quiet --offline --release --locked --manifest-path "$c/Cargo.toml" --target-dir "$w"
done
rustc +1.95.0 --edition=2024 -O "$p/../auxiliary-set/compare.rs" -L dependency="$w/release/deps" --extern node115_funding_read_reset="$w/release/libnode115_funding_read_reset.rlib" --extern node115_packed_date_difference="$w/release/libnode115_packed_date_difference.rlib" -o "$w/check"
sed 's/ |.*//' "$w/target" | "$w/check" > "$w/actual"
cmp "$w/target" "$w/actual"
(cd "$w"; sha256sum target actual)
