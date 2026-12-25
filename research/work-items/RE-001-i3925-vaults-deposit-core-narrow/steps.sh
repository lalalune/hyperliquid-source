set -eu
p=research/work-items/RE-001-i3925-vaults-deposit-core-narrow
src=research/work-items/RE-001-i3925-p01-deposit-core/harness
t=${1:?empty target directory}
n=$(python3 -c "import json; print(len(json.load(open('$p/steps.json'))))")
for i in $(seq 1 $n); do
  rm -rf "$t/h"; mkdir -p "$t/h/x/y/z"; cp -R $src "$t/h/x/y/z/"; ln -s "$(pwd)/src" "$t/h/src"
  name=$(python3 - "$p/steps.json" "$i" "$t/h/x/y/z/harness" <<'PYEOF'
import json, sys
steps = json.load(open(sys.argv[1]))[:int(sys.argv[2])]
for s in steps:
    for f, old, new in s["edits"]:
        path = sys.argv[3] + "/" + f
        x = open(path).read(); assert x.count(old) == 1, (s["name"], old); open(path, "w").write(x.replace(old, new))
print(steps[-1]["name"])
PYEOF
)
  rm -rf "$t/t/release/deps"/*.bc "$t/t/release/deps"/*.o
  CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --manifest-path "$t/h/x/y/z/harness/Cargo.toml" --target-dir "$t/t" > "$t/build-$name.log" 2>&1 || { echo "$name: build failed"; tail -5 "$t/build-$name.log"; continue; }
  echo "step $i $name:"; python3 -B $p/compare.py "$t/t/release/deps"
  echo -n "  withdraw_check size: "; python3 -B research/work-items/RE-001-i3925-p01-deposit-core/packet.py --sizes "$t/t/release/deps" withdraw_check
done
