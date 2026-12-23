#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
num=research/work-items/RE-004-i3908-qtys-finite-clamp-scale/harness/hl_num.rs
mkdir -p work
o=$(mktemp -d work/routes.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,capstone,elftools; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
(cd "$p" && sha256sum credit.rs)
sha256sum "$num"
flags=(--remap-path-prefix "$p/l1=l1" --edition 2021 -Copt-level=3 -Coverflow-checks=yes)
for b in first second; do
    mkdir "$o/$b"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=1 -Cembed-bitcode=yes --crate-type rlib "$num" --out-dir "$o/$b"
    args=(-Clto=thin -Ccodegen-units=16 --crate-name credit --extern "hl_num=$o/$b/libhl_num.rlib")
    if [ "$b" = first ]; then
        rustc +1.95.0 "${flags[@]}" "${args[@]}" --test "$p/credit.rs" -o "$o/tests"
        "$o/tests" --test-threads=1
    fi
    rustc +1.95.0 "${flags[@]}" "${args[@]}" --crate-type cdylib -Csave-temps "$p/credit.rs" --out-dir "$o/$b"
    python3 -B "$p/check_dist.py" "$o/$b" "$@"
    set --
done
