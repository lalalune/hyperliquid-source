#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
mkdir -p work
o=$(mktemp -d work/pair-check.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,capstone,elftools; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
(cd "$p" && sha256sum pair.rs)
flags=(--edition 2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 -Clto=thin)
for layout in long short; do
    rustc +1.95.0 "${flags[@]}" --cfg "$layout" --test "$p/pair.rs" -o "$o/test"
    "$o/test" --test-threads=1
done
for b in first second; do
    for layout in long short; do
        dir="$o/$b/$layout"
        mkdir -p "$dir"
        rustc +1.95.0 "${flags[@]}" --cfg "$layout" --crate-type cdylib -Csave-temps --out-dir "$dir" "$p/pair.rs"
    done
    python3 -B "$p/check_pair.py" "$o/$b" "$@"
    set --
done
