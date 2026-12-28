#!/usr/bin/env bash
# RE-001 #3906 / RE-002 #11364. Compile only our own probes and library.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
mkdir -p work
root=$(mktemp -d "$PWD/work/metric-writers.XXXXXXXX")
echo "$root"
here=research/work-items/RE-002-i11364-unwind-sweep-foundation-metrics
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 CARGO_NET_OFFLINE=true
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --release --offline --locked --lib \
    --manifest-path src/node115-base/Cargo.toml --target-dir "$root/library"
bash research/work-items/RE-012-node115-json-line-writer/build.sh "$root/json"
for limit in 55 60; do
    bash "$here/compile.sh" "$root/$limit" "$root/library/release/deps" "$root/json/target/release/deps" "$limit"
done
python3 -B "$here/replay.py" --objects "$root" "$@"
