#!/usr/bin/env bash
set -eu
out=work/risk-newtype-de-cfi
cargo +1.95.0 rustc --manifest-path src/node115-risk-newtype-de/Cargo.toml --offline --locked --release --bin risk_newtype_de --target-dir "$out" -q -- -C save-temps
echo "built FDE rows (pc ranges are section-relative)"
for obj in "$out"/release/deps/risk_newtype_de-*.risk_newtype_de.*-cgu.*.rcgu.o; do readelf --debug-dump=frames-interp "$obj"; done | awk "/FDE/{p=0} /pc=0+\.\.0+11$/{p=1} p"
echo "target FDE rows"
readelf --debug-dump=frames-interp artifacts/node/115/hl-node | awk "/FDE/{p=0} /pc=0+(3c04a00|3c05340|3c0bf40)\./{p=1} p"
