#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
p=$(dirname "$q")/tier-vector-reuse
z=work/i3908/largemap
mkdir -p "$z"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
bash "$p/build.sh" >work/i3908/vector.log
cmp "$p/result.log" work/i3908/vector.log
head -4 work/i3908/vector.log
readelf --version | head -1
python3 -B "$q/deque.py"
t=$(mktemp -d "$z/layout.XXXXXX")
cp -r "$z/harness/." "$t/"
cat "$q/layout.rs" >> "$t/l1/src/storage.rs"
CARGO_TARGET_DIR="$PWD/$z/layout-tests" cargo +1.95.0 test --offline --locked \
 --manifest-path "$t/l1/Cargo.toml" --lib tier_deque_layout -- --nocapture --test-threads=1 |
 sed -E 's/^test .* \.\.\. layouts=/layouts=/;s/; finished in .*$//;/^$/d'
