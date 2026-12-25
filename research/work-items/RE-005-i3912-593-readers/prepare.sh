#!/usr/bin/env bash
set -euo pipefail
# Build both share validators and reuse their two locked dependency graphs.
source "$(dirname "$0")/build.sh"
mkdir "$out"/{prep-src,prep,one-cgu}
src="$out/prep-src"
cp "$out"/src/{ex,types}.rs "$p"/{prepare,prep_cases}.rs "$src"
cp src/node115-base/src/l1_map.rs "$src"
cp "$root"/RE-010-i3919-exchange-l1map-try-collect/probe/base/src/lib.rs "$src"/base.rs
sed 's/^fn validate/pub(super) fn validate/' "$out/src/shares.rs" >"$src/shares.rs"
# 0x104 carries the borrowed unsupported-spot message. The niche is unchanged.
grep -Fq ',E260,' "$out/src/model.rs"
sed "s/,E260,/,E260(\&'static str),/" "$out/src/model.rs" >"$src/model.rs"
(cd "$src" && sha256sum *.rs)
args[0]=--edition=2024
for mode in prep one-cgu; do
    units=16
    if [[ $mode == one-cgu ]]; then units=1; fi
    echo "mode=$mode codegen-units=$units"
    (cd "$src" && rustc +1.95.0 "${args[@]}" --emit=obj -Csave-temps -Clto=thin -Ccodegen-units="$units" \
        --out-dir "$out/$mode" prepare.rs)
done
rustc +1.95.0 "${args[@]}" --test -Clto=thin -Ccodegen-units=1 \
    -o "$out/prep-fixtures" "$src/prepare.rs"
"$out/prep-fixtures" --test-threads=1 prep_cases::
