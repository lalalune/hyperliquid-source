#!/bin/bash
# SPDX-License-Identifier: MIT
set -euo pipefail
root=$(pwd)
packet=research/work-items/RE-004-i3908-perp-price-view
mkdir -p work
base=$(mktemp -d "$root/work/perp-price-view-XXXXXX")
trap 'rm -rf -- "$base"' EXIT
tmp=$base/probe
vectors=research/work-items/RE-004-node115-pdi-range
mkdir -p "$base/$vectors"
cp "$vectors/pdi-range-vectors.tsv" "$base/$vectors"
export LC_ALL=C
rustc +1.95.0 -vV
python3 -B -c 'import capstone, elftools, platform; print("python", platform.python_version(), "capstone", capstone.__version__, "pyelftools", elftools.__version__)'
mkdir -p "$tmp/quantity_preparation"
cp src/node115-assets/src/pdi.rs "$tmp"
cp src/node115-quantity-preparation/pdi_range.rs "$tmp/quantity_preparation"
cp src/node115-risk-mark-clear/src/lib.rs "$tmp/types.rs"
cp src/l1-shared/src/decimal_scaler.rs "$tmp"
cp research/work-items/RE-001-node115-l1map-word-collector/rows.rs "$tmp"
python3 -B - "$tmp/jem.rs" <<'PY'
from pathlib import Path
import sys
src = Path("research/work-items/RE-001-node115-oracle-row-cleanup/cleanup.rs").read_text()
Path(sys.argv[1]).write_text(src.split("mod jem {\n")[1].split("\n}\n")[0])
PY
cp "$packet"/{risk,cases}.rs "$tmp"
cp "$packet/view.rs" "$tmp/probe.rs"
(
    cd "$tmp"
    flags=(+1.95.0 -Copt-level=3 -Coverflow-checks=yes --edition=2024)
    rustc "${flags[@]}" --crate-name risk --crate-type rlib -Cembed-bitcode=yes -o librisk.rlib risk.rs
    flags+=(--crate-name probe --extern risk=librisk.rlib)
    for profile in grouped expanded; do
        echo "profile $profile"
        cfg=()
        opts=()
        if [[ $profile == grouped ]]; then
            opts=(-Cpasses=sink -Cllvm-args=-likely-branch-weight=3)
        else
            cfg=(--cfg expanded)
        fi
        rustc "${flags[@]}" "${cfg[@]}" --test -o checks probe.rs
        ./checks --test-threads=1
        mkdir obj
        rustc "${flags[@]}" "${cfg[@]}" --crate-type cdylib -Clto=thin -Ccodegen-units=10 \
            -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all \
            -Clink-arg=-Wl,--build-id=none -o obj/libprobe.so "${opts[@]}" probe.rs
        mv obj "$profile"
    done
)
python3 -B "$packet/compare.py" "$tmp" "$@"
