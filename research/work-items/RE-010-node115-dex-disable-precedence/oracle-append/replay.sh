#!/bin/bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
python3 -V
readelf --version | head -1
readelf -wf "$b" | grep -E 'pc=000000000(446bf60|38b3f90|3cdfaa0|3709480)'
readelf -WS "$b" | grep ' .text '
readelf -Wr "$b" | grep -E '^0*(64e6160|64dfa18)'
objdump -d -Mintel --start-address=0x38b41ee --stop-address=0x38b4235 "$b" | sed "s/[[:space:]]*$//"
objdump -d -Mintel --start-address=0x3cdfaa0 --stop-address=0x3cdfedd "$b" | sed "s/[[:space:]]*$//"
packet=$(dirname "$0")
base=d3251a045921e0bf4b8b4740f7e03273a23a8cdf
dir=$(mktemp -d work/schema.XXXXXX)
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$dir"
compare() {
    cargo build -q --locked --offline --release --manifest-path "$1/src/dex-registry/Cargo.toml" --target-dir "$dir/$2"
    rustc -O --edition 2021 "$packet/compare.rs" -L dependency="$dir/$2/release/deps" --extern dex_registry="$dir/$2/release/libdex_registry.rlib" -o "$dir/$2/run"
}
echo "RE-010 base $base"
if compare "$dir" before 2>"$dir/base.log"; then exit 1; fi
grep -m1 'unresolved import' "$dir/base.log"
compare . after
"$dir/after/run" >"$dir/results"
python3 "$packet/oracle.py" "$b" "$dir/results"
sha256sum <"$dir/results"
cargo test --offline --locked -q --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/after" --test integration --test quote_migration_state --test registration_pair
cargo test --release --offline --locked -q --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/after" --test integration --test quote_migration_state --test registration_pair
echo "RE-010 oracle append complete"
