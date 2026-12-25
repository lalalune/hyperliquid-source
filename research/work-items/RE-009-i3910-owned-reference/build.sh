#!/usr/bin/env bash
# Linux x86-64. Only compile the Rust inspection links. Never execute them.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export REPO="$PWD" CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export RUSTUP_TOOLCHAIN=1.95.0 PYTHONDONTWRITEBYTECODE=1
unset OPEN_DEPS RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER JEMALLOC_OVERRIDE
sha256sum --check --quiet "$here/inputs.sha256"
out=${1:?choose a fresh directory under work}
mkdir "$out"
out=$(realpath "$out")
cp "$here"/*.py "$here"/*.sh "$out/"
cd "$out"
export TMPDIR="$out"
rustc +1.95.0 -vV
cargo +1.95.0 -V
python3 -B -c 'import sys,capstone,elftools; print(sys.version,capstone.__version__,elftools.__version__)'
bash deps.sh
bash core.sh
mkdir corebase
(cd corebase; ln -s ../core/release/deps/core_open-*.rcgu.o .)
python3 -B generate.py "$REPO" internal internal
bash base.sh internal deps
bash hub.sh hs6 6 single
bash open.sh o2m 2 evm home method
python3 -B review.py owned=internal hub=hs6 chain=hs6 open=o2m open=corebase
python3 -B capture.py objects.json owned=internal hub=hs6 open=o2m
for shape in registration pie; do
    python3 -B generate.py "$REPO" "$shape"
    bash base.sh "$shape" deps "$shape"
done
bash cargo.sh
bash hub.sh hs4 4 single
bash hub.sh hb5 5 bridge
python3 -B review.py owned=registration owned=pie hub=hs4 hub=hb5 chain=hb5
bash open.sh open2 2 evm
bash open.sh open2i 2 evm io it
bash open.sh o2u 2 evm home unchecked
bash open.sh o2i 2 evm home io it unchecked
python3 -B review.py open=open2 open=open2i open=o2u open=o2i
for option in cold50 cold51 nodse glue; do
    bash open.sh "o-$option" 2 evm home method "$option"
    python3 -B review.py "open=o-$option"
done
bash open.sh o-lean 2 evm home method lean
python3 -B review.py open=o-lean drop=o-lean
python3 -B pack.py
python3 -B trace.py o-lean trace.json
python3 -B capture.py glue.json open=o-glue
sha256sum records.json chain.json objects.json controls.json
