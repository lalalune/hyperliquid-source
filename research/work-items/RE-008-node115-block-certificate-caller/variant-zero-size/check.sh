set -eu
d=$(dirname "$0")
c=src/node115-certificate-caller
mkdir -p work
export CARGO_TARGET_DIR="$PWD/work/i3926-build"
bash "$d/../timeout-size/check.sh" >work/i3926-counter.log
grep 'passed$' work/i3926-counter.log
rustc -Vv
python3 -B "$d/trace_block.py"
python3 -B "$d/fixtures.py"
for profile in debug release; do
    flag=
    if [ "$profile" = release ]; then flag=--release; fi
    cargo build --quiet --offline --locked $flag --manifest-path "$c/Cargo.toml" --message-format=json >work/i3926-build.json
    lib="$CARGO_TARGET_DIR/$profile"
    nested=$(python3 -c 'import json; print(next(f for x in map(json.loads, open("work/i3926-build.json")) if x.get("target", {}).get("name") == "node115_nested_certificate_decision" for f in x["filenames"] if f.endswith(".rlib"))) ')
    echo "$profile"
    rustc --edition=2024 --test work/i3926-block.rs -L dependency="$lib/deps" --extern node115_nested_certificate_decision="$nested" --extern node115_certificate_caller="$lib/libnode115_certificate_caller.rlib" -o work/i3926-block
    work/i3926-block
    cargo test --offline --locked --quiet $flag --manifest-path "$c/Cargo.toml"
done
sha256sum artifacts/node/115/hl-node
