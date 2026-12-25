#!/bin/bash
# build.sh OUT [KEY...]: build existing harnesses at the codegen-unit count that plan.tsv gives
# for their own package, with the cargo features it names, and keep the objects of its library
# and binaries in OUT/KEY. rustc shortens a long object name at its front, so the crate name may
# follow a hash. Nothing is run.
set -eu
out=$1; shift
here=$(dirname "$0")
export CARGO_TARGET_DIR=$PWD/$out/target CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
deps=$CARGO_TARGET_DIR/release/deps
names() { # package name, then the crate names of its targets
    python3 - "$1" <<'PY'
import sys, tomllib
from pathlib import Path
m = tomllib.load(open(sys.argv[1], "rb"))
print(m["package"]["name"])
bins = [b["name"] for b in m.get("bin", [])] + [p.stem for p in Path(sys.argv[1]).parent.glob("src/bin/*.rs")]
print(*sorted({x.replace("-", "_") for x in [m["package"]["name"], m.get("lib", {}).get("name", m["package"]["name"]), *bins]}))
PY
}
while IFS=$'\t' read -r key harness units features; do
    [ $# = 0 ] || [[ " $* " = *" $key "* ]] || continue
    m=research/work-items/$harness/Cargo.toml
    { read -r package; read -r crates; } < <(names "$m")
    mkdir -p "$out/$key" "$deps"
    find "$deps" -name '*.rcgu.o' -delete
    rm -rf "$CARGO_TARGET_DIR/release/.fingerprint/$package"-*
    args=(); [ "$features" = - ] || args=(--features "$features")
    cargo +1.95.0 build -q --manifest-path "$m" --locked --offline --release -j4 "${args[@]}" \
        --config "profile.release.package.\"$package\".codegen-units=$units"
    for c in $crates; do
        find "$deps" \( -name "$c-*.rcgu.o" -o -name "*-*.$c-*.rcgu.o" -o -name "$c.$c.*.rcgu.o" \) -exec mv -t "$out/$key" {} +
    done
    find "$deps" -name '*.bc' -delete
done < "$here/plan.tsv"
rm -rf "$CARGO_TARGET_DIR"
