#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
q=research/work-items/RE-002-node115-elf-root-maps
mkdir "$1"
d=$(cd "$1" && pwd)
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
rustc +1.95.0 -vV
for attempt in one two; do
    s=$d/$attempt
    mkdir "$s"
    cp "$q/root.rs" "$q/build.sh" "$s"
    python3 -B "$p/bridge.py" extend "$s"
    bash "$s/build.sh" "$s"
    rustc +1.95.0 --edition=2024 --crate-type=lib -Copt-level=3 -Coverflow-checks=true \
        -Ccodegen-units=1 --emit=obj --out-dir "$s" "$s/visitors.rs"
    python3 -B "$p/bridge.py" observe "$s" > "$d/$attempt.json"
done
cmp "$d/one.json" "$d/two.json"
if test -f "$p/bridge.json"; then cmp "$d/one.json" "$p/bridge.json"; fi
sha256sum "$d/"{one,two}.json
