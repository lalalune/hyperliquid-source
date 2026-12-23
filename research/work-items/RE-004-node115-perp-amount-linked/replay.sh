#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
mkdir -p work
out=$(mktemp -d work/perp-amount.XXXXXXXX)
rustc +1.95.0 -Vv
python3 -c 'import platform,capstone,elftools; print(platform.python_version(),capstone.__version__,elftools.__version__)'
sha256sum artifacts/node/115/hl-node "$p/perp.rs" research/work-items/RE-004-node115-perp-twap-trigger/census.py
rustfmt +1.95.0 --edition 2021 --check "$p/perp.rs"
cp "$p/perp.rs" "$out"
cp -r "$p/l1" "$out/l1"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=8 --remap-path-prefix="$out"=amount --remap-path-prefix="$out/l1"=l1)
rustc +1.95.0 "${flags[@]}" --test "$out/perp.rs" -o "$out/tests"
"$out/tests" --test-threads=1
for pass in a b changed; do
    mkdir "$out/$pass"
    if [[ $pass == changed ]]; then
        sed -i 's/size > pos.unsigned_abs()/size >= pos.unsigned_abs()/' "$out/perp.rs"
    fi
    rustc +1.95.0 "${flags[@]}" --crate-type cdylib -Clto=thin -Csave-temps -Cllvm-args=-threads=2 \
        --out-dir "$out/$pass" "$out/perp.rs"
done
python3 -B "$p/census.py" "$out" "$@"
