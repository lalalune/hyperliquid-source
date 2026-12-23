#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
s=src/node115-signed-action-four-field
d=$(mktemp -d work/sequence.XXXXXX)
rustc -V
cargo -V
python3 -c 'import sys,capstone; print(sys.version.split()[0],capstone.__version__)'
uname -sm
sha256sum artifacts/node/115/hl-node "$s"/{Cargo.lock,src/delayed_json.rs}
python3 -B "$p/read.py" > "$d/target.txt"
cmp "$p/target.txt" "$d/target.txt"
cargo test --locked --offline --manifest-path "$s/Cargo.toml" -- --test-threads=1
cargo build --locked --offline --manifest-path "$s/Cargo.toml"
compile() {
    rustc --edition 2021 --extern node115_signed_action_four_field="$s/target/debug/libnode115_signed_action_four_field.rlib" "$d/compare.rs" -o "$d/compare"
}
cp "$p/compare.rs" "$d/"
compile
"$d/compare"
sed -i 's/^1dbe725 49b80026/1dbe725 49b80024/' "$d/target.txt"
compile
if "$d/compare" 2>"$d/error"; then exit 1; fi
grep 'last=false after_comma=false byte=9$' "$d/error"
echo 'negative control: removing the tab bit was detected'
