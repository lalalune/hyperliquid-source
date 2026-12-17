#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
s=src/node115-position-transition
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b" "$s"/{Cargo.lock,src/{lib,tree}.rs}
rustc -V; cargo -V; objdump -v | head -1; python3 -V
python3 -c 'import capstone; print(capstone.__version__)'
readelf -WS "$b" | grep ' \.text '
readelf -wf "$b" | grep -E 'pc=0+(3cd9410|3cd25c0|3708e80|34f7150)\.'
function show_range() {
    objdump -dw -Mintel --start-address="$1" --stop-address="$2" "$b"
}
sha256sum "$p/../tree-search-3cd2883/trace.py"
readelf -rW "$b" | grep -E "064df(480|508|568) "
show_range 0x3cd286e 0x3cd295d
show_range 0x3cd9410 0x3cd95aa
show_range 0x3708e80 0x3708f92
show_range 0x6355830 0x635584c
show_range 0x34f7150 0x34f7b17
show_range 0x34f7b17 0x34f7c46
show_range 0x34f7c5b 0x34f7e86
mkdir -p work
t=$(mktemp -d work/tree.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
export CARGO_TARGET_DIR=$PWD/$t/build
cargo fmt --manifest-path "$s/Cargo.toml" --check
for profile in dev release; do
    cargo test --offline --locked --manifest-path "$s/Cargo.toml" --profile "$profile" --quiet -- --test-threads=1
done
cp "$p/probe.rs" "$s/src/tree.rs" "$t"
sha256sum "$p/../tree-root-3708ee4/check.py" "$p/probe.rs" "$p/cascade.py"
rustc --edition 2024 "$t/probe.rs" -o "$t/check"
python3 -B "$p/cascade.py" "$t/check"
rustc -O --edition 2024 "$t/probe.rs" -o "$t/optimized"
python3 -B "$p/cascade.py" "$t/optimized"
git show defdf513f044252f21c3b14431fe41567f350bb8:"$s/src/tree.rs" > "$t/tree.rs"
rustc --edition 2024 "$t/probe.rs" -o "$t/check"
if python3 -B "$p/cascade.py" "$t/check" 2>"$t/error"; then exit 1; fi
grep 'NeedsSplit' "$t/error"
for change in 's/if level != 0 {/if level != 0 { image[left + pivot * 64 + 63] ^= 1;/' 's/link_child(image, right, old - pivot - 1, child);/link_child(image, right, old - pivot - 1, child); image[left + CHILDREN + 8 * old] = 255;/'; do
    sed "$change" "$s/src/tree.rs" > "$t/tree.rs"
    rustc --edition 2024 "$t/probe.rs" -o "$t/check"
    if python3 -B "$p/cascade.py" "$t/check" 2>"$t/error"; then exit 1; fi
    echo "Expected rejection $change"
    grep '^AssertionError:' "$t/error"
done
