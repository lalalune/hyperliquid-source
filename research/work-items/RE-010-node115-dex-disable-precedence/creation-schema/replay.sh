#!/bin/bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
python3 -V
readelf --version | head -1
readelf -wf "$b" | grep -E 'pc=000000000(4469de0|2c46270|2bc17c0|38b4bf0|447edf0|38b4550|38b3f90)'
readelf -WS "$b" | grep ' .text '
readelf -Wr "$b" | grep -E '^0*(64e7c28|64eaaa0|64e7c38|64e7c48)'
packet=$(dirname "$0")
base=c59f39a2a9de4910a8f8540363add4969ab8254f
dir=$(mktemp -d work/schema.XXXXXX)
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$dir"
compare() {
    cargo build -q --locked --offline --release --manifest-path "$1/src/dex-registry/Cargo.toml" --target-dir "$dir/$2"
    rustc -O --edition 2021 "$packet/compare.rs" -L dependency="$dir/$2/release/deps" --extern dex_registry="$dir/$2/release/libdex_registry.rlib" -o "$dir/$2/run"
}
echo "RE-010 base $base"
if compare "$dir" before 2>"$dir/base.log"; then exit 1; fi
grep -m1 'no method named .prepare_registration' "$dir/base.log"
compare . after
"$dir/after/run" >"$dir/results"
python3 "$packet/oracle.py" "$b" "$dir/results"
sha256sum <"$dir/results"
cargo test --offline --locked -q --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/after"
cargo test --release --offline --locked -q --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/after"
