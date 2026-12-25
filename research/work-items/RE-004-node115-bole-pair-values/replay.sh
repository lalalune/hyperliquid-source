#!/usr/bin/env bash
# RE-004 #3908: rebuild 0x4215360 twice, build a lane-order control and a one-unit control, run the census.
set -euo pipefail
p=$(dirname "$0")
mkdir -p work
out=$(mktemp -d work/bole-pair-values.XXXXXXXX)
unset RUSTFLAGS
rustc +1.95.0 -Vv
python3 -c 'import platform,capstone,elftools; print(platform.python_version(),capstone.__version__,elftools.__version__)'
sha256sum artifacts/node/115/hl-node "$p/probe.rs" "$p/verify.py"
rustfmt +1.95.0 --edition 2021 --check "$p/probe.rs"
flags=(--remap-path-prefix "$p/=" --edition=2021 -Copt-level=3 -Coverflow-checks=yes --crate-type cdylib
       -Clto=thin -Csave-temps -Cllvm-args=-threads=2)
for pass in a b changed single; do
    mkdir "$out/$pass"
    src="$p/probe.rs"
    units=16
    if [[ $pass == changed ]]; then
        python3 - "$src" "$out/probe.rs" <<'PY'
import sys
s = open(sys.argv[1]).read()
borrow = "    let borrow = shares_to_wei(env.position.borrow_shares, env.reserve.borrow_index, true)\n        .map(|wei| token_ntl(env, wei));\n"
supply = "    let supply = shares_to_wei(env.position.supply_shares, env.reserve.supply_index, false)\n        .map(|wei| token_ntl(env, wei));\n"
assert s.count(borrow + supply) == 1
open(sys.argv[2], "w").write(s.replace(borrow + supply, supply + borrow))
PY
        src="$out/probe.rs"
        cp -r "$p/l1" "$out/l1"
    elif [[ $pass == single ]]; then
        units=1
    fi
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=$units --out-dir "$out/$pass" "$src"
done
python3 -B "$p/verify.py" --build "$out" "$@"
python3 -B "$p/verify.py"
