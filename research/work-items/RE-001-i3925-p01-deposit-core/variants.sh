set -eu
p=research/work-items/RE-001-i3925-p01-deposit-core
t=${1:?empty target directory}
for name in $(python3 -c "import json; print(' '.join(v['name'] for v in json.load(open('$p/variants.json'))))"); do
  rm -rf "$t/h"; mkdir -p "$t/h/x/y/z"; cp -R $p/harness "$t/h/x/y/z/"; ln -s "$(pwd)/src" "$t/h/src"
  python3 - "$p/variants.json" "$name" "$t/h/x/y/z/harness" <<'PYEOF'
import json, sys
for v in json.load(open(sys.argv[1])):
    if v["name"] != sys.argv[2]: continue
    for f, old, new in v["edits"]:
        path = sys.argv[3] + "/" + f
        s = open(path).read(); assert s.count(old) == 1, (v["name"], old); open(path, "w").write(s.replace(old, new))
PYEOF
  rm -rf "$t/t/release/deps"/*.bc "$t/t/release/deps"/*.o
  CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --manifest-path "$t/h/x/y/z/harness/Cargo.toml" --target-dir "$t/t" > "$t/build-$name.log" 2>&1 || { echo "$name: build failed"; tail -5 "$t/build-$name.log"; continue; }
  echo -n "$name: "; python3 -B $p/eqcount.py "$t/t/release/deps"; echo -n "  withdraw_check size: "; python3 -B $p/packet.py --sizes "$t/t/release/deps" withdraw_check
done
