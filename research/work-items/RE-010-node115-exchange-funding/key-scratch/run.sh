set -euo pipefail
p=$(dirname "$0")
w=${1:?fresh build directory}
mkdir -p "$w"
s=src/node115-funding-read-reset
d=src/node115-packed-date-difference
rustc +1.95.0 -Vv
python3 -V
sha256sum "$p"/{trace.py,../key-vector/vector.py,../auxiliary-set/compare.rs,../read-frontier/probe.py} research/work-items/RE-010-node115-exchange-transitions/periodic.py tools/{bole_rate115,funding_rate115}.py "$s"/{Cargo.*,*.rs} "$d"/{Cargo.*,src/lib.rs}
python3 -B "$p/trace.py" >"$w/trace"
grep -v '^[02] ' "$w/trace"
grep '^[02] ' "$w/trace" >"$w/target"
test "$(wc -l <"$w/target")" = 56
for c in "$d" "$s"; do
 cargo +1.95.0 test --quiet --offline --release --locked --manifest-path "$c/Cargo.toml" --target-dir "$w" | grep 'test result' | sed 's/ finished in .*//'
 cargo +1.95.0 build --quiet --offline --release --locked --manifest-path "$c/Cargo.toml" --target-dir "$w"
done
rustc +1.95.0 --edition=2024 -O "$p/../auxiliary-set/compare.rs" -L dependency="$w/release/deps" --extern node115_funding_read_reset="$w/release/libnode115_funding_read_reset.rlib" --extern node115_packed_date_difference="$w/release/libnode115_packed_date_difference.rlib" -o "$w/check"
sed 's/ |.*//' "$w/target" | "$w/check" > "$w/actual"
cmp "$w/target" "$w/actual"
(cd "$w"; sha256sum target actual)
