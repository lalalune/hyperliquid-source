set -u
d=$(dirname "$0")
out=work/risk-try-hold-scan
rm -rf "$out"; mkdir -p "$out"
cp -r src/node115-risk-spot-try-hold/Cargo.toml src/node115-risk-spot-try-hold/Cargo.lock src/node115-risk-spot-try-hold/ext "$out"/
mkdir -p "$out"/src
for f in direct base_first eq_false match_bool fields_then_meta; do
  python3 "$d"/variants.py $f "$out"/src/main.rs
  rm -rf "$out"/target/release/deps/spot_try_hold-*.o
  (cd "$out" && cargo +1.95.0 rustc --offline --locked --release --bin spot_try_hold -q -- --emit=obj 2>&1 | grep -A4 "^error")
  echo "form $f"
  python3 "$d"/compare.py "$out"/target/release/deps/spot_try_hold-*.o spot_try_hold 0x3c0de20 0x3c0de96 | grep -E "^built|raw equal" | sed "s/^/  /"
done
