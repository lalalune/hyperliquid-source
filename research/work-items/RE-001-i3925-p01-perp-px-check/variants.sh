set -eu
p=research/work-items/RE-001-i3925-p01-perp-px-check
t=${1:?target directory}
w=$t/src-copy
rm -rf "$w"; mkdir -p "$w"; cp -r $p/harness "$w/harness"
sed -i 's#\.\./\.\./\.\./\.\./#'"$PWD"'/#' "$w/harness/Cargo.toml"
i=0
while IFS= read -r body; do
  i=$((i+1))
  printf '%s\n' "$body" > "$w/harness/asset/src/lib.rs"
  CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --manifest-path "$w/harness/Cargo.toml" --target-dir "$t/build" > "$t/b.log" 2>&1
  echo "variant $i: $(python3 -B $p/packet.py --sizes $t/build/release/deps checked_px | tr '\n' ' ')| $body"
done < $p/variants.txt
