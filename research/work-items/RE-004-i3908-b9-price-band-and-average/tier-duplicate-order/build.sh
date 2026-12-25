#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
p=$(dirname "$q")/large-tier-map
z=work/i3908/largemap
mkdir -p "$z"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
bash "$p/build.sh" > "$z/order-base.log"
cmp "$p/result.log" "$z/order-base.log"
head -4 "$z/order-base.log"
python3 -B "$q/compare_order.py"
# Exercise the exact storage source in a separate test copy.
t=$(mktemp -d "$z/order.XXXXXX")
cp -r "$z/harness/." "$t/"
cat "$q/order.rs" >> "$t/l1/src/storage.rs"
CARGO_TARGET_DIR="$PWD/$z/order-tests" cargo +1.95.0 test --offline --locked \
 --manifest-path "$t/l1/Cargo.toml" --lib duplicate_order -- --nocapture --test-threads=1 |
 sed -E 's/^test .* \.\.\. input/input/;s/; finished in .*$//;/^$/d'
