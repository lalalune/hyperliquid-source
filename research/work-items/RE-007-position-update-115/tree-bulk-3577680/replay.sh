#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-position-transition
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b" "$s"/{Cargo.lock,src/{lib,tree}.rs} "$p"/{check.py,probe.rs,../tree-search-3cd2883/trace.py}
rustc -V; cargo -V; objdump -v|head -1; python3 -V
python3 -c 'import capstone;print(capstone.__version__)'
readelf -WS "$b"|grep ' \.text '
readelf -wf "$b"|grep -E 'pc=0+(35255d0|3577680|388e7c0|3cd25c0)\.'
readelf -rW "$b"|grep -E '064df(480|508|568|4a0) '
show_range() {
    objdump -dw -Mintel --start-address="$1" --stop-address="$2" "$b"
}
show_range 0x3cd2700 0x3cd2781
show_range 0x3cd2856 0x3cd286e
show_range 0x388e7c0 0x388e968
show_range 0x3577680 0x3577d57
show_range 0x35255d0 0x352584f
show_range 0x352590e 0x3525920
mkdir -p work
t=$(mktemp -d work/risk.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
export CARGO_TARGET_DIR=$PWD/$t/build
cargo fmt --manifest-path "$s/Cargo.toml" --check
for profile in dev release; do
    cargo test --offline --locked --manifest-path "$s/Cargo.toml" --profile "$profile" --quiet -- --test-threads=1
done
cp "$p/probe.rs" "$s/src/tree.rs" "$t"
build() {
    rustc -A dead_code --edition 2024 "$@" "$t/probe.rs" -o "$t/check"
}
build
python3 -B "$p/check.py" "$t/check"
build -O
python3 -B "$p/check.py" "$t/check"
git show 0476d17f4b35275a71d5c4186ec3509093493b52:"$s/src/tree.rs" > "$t/tree.rs"
if build 2>"$t/error"; then exit 1; fi
grep 'cannot find function.*bulk_from_sorted' "$t/error"
for change in 's/let minimum = CAPACITY \/ 2;/let minimum = 4;/' 's/root, separators, leaf/root, 0, leaf/'; do
    sed "$change" "$s/src/tree.rs" > "$t/tree.rs"
    build
    if python3 -B "$p/check.py" "$t/check" 2>"$t/error"; then exit 1; fi
    echo "Expected rejection $change"
    grep '^AssertionError:' "$t/error"
done
