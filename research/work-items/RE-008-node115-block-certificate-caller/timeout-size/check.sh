set -eu
d=$(dirname "$0")
c=src/node115-certificate-caller
mkdir -p work
export CARGO_TARGET_DIR="$PWD/work/i3926-build"
rustc -Vv
python3 -B "$d/trace.py"
python3 -B "$d/../timeout-ring-order/replay.py" >work/i3926-ring-trace
python3 -B "$d/../timeout-tree-order/tree.py" >work/i3926-tree-trace
# Reuse both independent cursor fixtures, adding size assertions at projection.
sed '/assert_eq!(rows, expected);/a\        let mut size = 0; node115_certificate_caller::count_timeout_bytes(\&mut size, \&rows).unwrap(); assert_eq!(size, 1 + live as u64 * 102);' "$d/../timeout-ring-order/check.rs" >work/ring_size.rs
sed '/let length = number/a\        let Parent::Composite {timeout_rows, ..} = \&block.parent else {unreachable!()}; let mut size = 0; node115_certificate_caller::count_timeout_bytes(\&mut size, timeout_rows).unwrap(); assert_eq!(length as u64, 65 + size);' "$d/../timeout-tree-order/check.rs" >work/tree_size.rs
for profile in debug release; do
    flag=
    if [ "$profile" = release ]; then flag=--release; fi
    cargo build --quiet --offline --locked $flag --manifest-path "$c/Cargo.toml" --message-format=json >work/i3926-build.json
    lib="$CARGO_TARGET_DIR/$profile"
    nested=$(python3 -c 'import json; print(next(f for x in map(json.loads, open("work/i3926-build.json")) if x.get("target", {}).get("name") == "node115_nested_certificate_decision" for f in x["filenames"] if f.endswith(".rlib"))) ')
    echo "$profile"
    for probe in work/ring_size.rs work/tree_size.rs "$d/bounds.rs"; do
        rustc --edition=2024 "$probe" -L dependency="$lib/deps" --extern node115_nested_certificate_decision="$nested" --extern node115_certificate_caller="$lib/libnode115_certificate_caller.rlib" -o work/i3926-size
        work/i3926-size
    done
done
cargo test --quiet --offline --locked --manifest-path "$c/Cargo.toml"
sha256sum artifacts/node/115/hl-node
