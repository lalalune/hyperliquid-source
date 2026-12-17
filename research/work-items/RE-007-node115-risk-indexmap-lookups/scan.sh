set -u
d=$(dirname "$0")
crate=src/node115-risk-indexmap-lookups
out=work/risk-indexmap-scan
rm -rf "$out"; mkdir -p "$out"
cp -r "$crate"/Cargo.toml "$crate"/Cargo.lock "$out"/
mkdir -p "$out"/src
sed -i 's|\.\./node115-risk-spot-hold-release|../../src/node115-risk-spot-hold-release|' "$out"/Cargo.toml
python3 "$d"/variants.py 1 insert 1 "$out"/check.rs
cmp "$out"/check.rs "$crate"/src/main.rs && echo "variants.py 1 insert 1 == committed src/main.rs"
for v in "0 get_mut 0" "1 get_mut 0" "3 get_mut 0" "1 insert 0" "1 insert 1" "1 insert 2"; do
  python3 "$d"/variants.py $v "$out"/src/main.rs
  rm -rf "$out"/target/release/deps/*.o
  (cd "$out" && cargo +1.95.0 rustc --offline --locked --release --bin risk_lookup -q -- --emit=obj 2>&1 | grep -A4 "^error")
  echo "variant N KIND M = $v"
  nm -S "$out"/target/release/deps/risk_lookup-*.o | grep -E 'require_row|value_of|get_index_of|4hash' | awk '{print "  " $2, substr($4,1,72)}'
done
echo "target FDE sizes: 0x3c06c10 0x85, 0x3c048f0 0xa8; target calls IndexMap::hash and IndexMapCore::get_index_of out of line"
