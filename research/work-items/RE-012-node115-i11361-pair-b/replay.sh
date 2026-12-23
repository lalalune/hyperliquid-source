#!/bin/sh
set -eu
p=research/work-items/RE-012-node115-i11361-pair-b
w=work/i11361-pair-b
mkdir -p "$w"
export TMPDIR="$PWD/$w" CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
echo "RE-012-node115-i11361-pair-b | sh $p/replay.sh"
uname -sm
python3 --version
rustc --version
cargo --version
sha256sum artifacts/node/115/hl-node tools/elf_index.py tools/fde_extents.py
echo "python3 -B $p/source.py"
python3 -B "$p/source.py"
echo "python3 -B $p/verify.py"
python3 -B "$p/verify.py"
sha256sum "$w/target.txt" "$w/payloads.tsv"
