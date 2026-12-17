set -u
d=$(dirname "$0")
out=work/risk-book-scan
rm -rf "$out"; mkdir -p "$out"/src
cp src/node115-risk-book-lookups/Cargo.toml src/node115-risk-book-lookups/Cargo.lock "$out"/
sed -i 's|\.\./node115-risk-spot-hold-release|../../src/node115-risk-spot-hold-release|' "$out"/Cargo.toml
for f in option_once_id_of branches_direct_get branches_id_of side_variable side_option_map side_match_guard tuple_side_first; do
  python3 "$d"/variants.py $f "$out"/src/main.rs
  rm -rf "$out"/target/release/deps/risk_book-*.o
  (cd "$out" && cargo +1.95.0 rustc --offline --locked --release --bin risk_book -q -- --emit=obj 2>&1 | grep -A4 "^error")
  echo "form $f"
  for w in "row_px 0x3c07530 0x3c075f3" "side_of 0x3c087b0 0x3c08902"; do
    python3 "$d"/compare.py "$out"/target/release/deps/risk_book-*.o $w | grep -E "^built [0-9]|raw equal" | sed "s/^/  ${w%% *}: /"
  done
done
