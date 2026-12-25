#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
p=$(dirname "$q")/tier-duplicate-order
z=work/i3908/largemap
mkdir -p "$z"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
bash "$p/build.sh" >work/i3908/parents.log
cmp "$p/result.log" work/i3908/parents.log
head -4 work/i3908/parents.log
readelf --version | head -1
python3 -B "$q/chain.py"
t=$(mktemp -d "$z/reuse.XXXXXX")
cp -r "$z/harness/." "$t/"
cat "$q/reuse.rs" >> "$t/l1/src/storage.rs"
CARGO_TARGET_DIR="$PWD/$z/reuse-tests" cargo +1.95.0 test --offline --locked \
 --manifest-path "$t/l1/Cargo.toml" --lib tier_vector_reuse -- --nocapture --test-threads=1 |
 sed -E 's/^test .* \.\.\. cap=/cap=/;s/; finished in .*$//;/^$/d'
