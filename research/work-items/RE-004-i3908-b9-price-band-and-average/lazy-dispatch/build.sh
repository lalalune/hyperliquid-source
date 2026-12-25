#!/bin/bash
set -eu
q=$(dirname "$0")
d=$(dirname "$q")
mkdir -p work/i3908
(cd "$d/state-search-chain" && sha256sum --quiet -c MANIFEST.sha256)
bash "$d/state-search-chain/build.sh" >work/i3908/lazy-chain.log
grep -E '^(rustc |commit-hash|host:|LLVM version|raw |test result:)' work/i3908/lazy-chain.log
python3 -B "$q/check.py"
