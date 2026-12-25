#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
s=src/node115-signed-action-four-field
d=$(mktemp -d work/fraction.XXXXXX)
uname -sm
rustc -V
cargo -V
python3 -c 'import sys,capstone; print(sys.version.split()[0],capstone.__version__)'
sha256sum artifacts/node/115/hl-node "$s/Cargo.lock" "$s/src/delayed_json.rs"
cargo test --locked --offline --manifest-path "$s/Cargo.toml" -- --test-threads=1
cargo build --locked --offline --manifest-path "$s/Cargo.toml"
sed s/read_unexpected_number/read_decimal_payload/g "$q/../integer-errors/probe.rs" > "$d/probe.rs"
rustc --edition 2021 --extern node115_signed_action_four_field="$s/target/debug/libnode115_signed_action_four_field.rlib" "$d/probe.rs" -o "$d/probe"
python3 -B "$q/compare.py" "$d/probe"
