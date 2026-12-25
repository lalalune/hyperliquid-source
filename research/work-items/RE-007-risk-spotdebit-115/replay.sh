#!/usr/bin/env bash
# Fresh working directory, no network or captured node execution.
set -euo pipefail
p=$(dirname "$0")
mkdir -p work
d=${DEBIT_OUT:-$(mktemp -d work/spotdebit.XXXXXXXX)}
echo "Linux x86-64 offline replay"
test "$(uname -sm)" = "Linux x86_64"
rustc +1.95.0 -vV
cargo +1.95.0 -V
cc --version | head -1
python3 -c 'import sys, capstone, elftools; print("python", sys.version.split()[0], "capstone", capstone.__version__, "pyelftools", elftools.__version__)'
base=research/work-items/RE-004-node115-spot-balance-apply-delta/harness/l1/src
sha256sum "$p"/{replay.sh,build.sh,verify.py,debit.rs,metadata.rs,cases.rs} \
    src/node115-{risk-spot-keyed-refresh,overflow-event}/Cargo.lock \
    src/node115-overflow-event/src/*.rs src/node115-base/src/l1_map.rs "$base"/{qtys,spot_clearinghouse}/*.rs \
    src/node115-risk-spot-hold-reserve/vendor/indexmap-2.7.1/src/{map,map/core,map/core/entry}.rs
bash "$p/build.sh" "$d"
python3 -B "$p/verify.py" "$d" "$@"
