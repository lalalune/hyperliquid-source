#!/usr/bin/env bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
out=$(realpath -m "$1")
test ! -e "$out"
mkdir -p "$out"
rustc +1.95.0 -Vv
python3 --version
for d in a b; do
    mkdir "$out/$d"
    cp "$p/probe.rs" "$out/$d"
    (
        cd "$out/$d"
        rustc +1.95.0 --crate-name shard_search --edition=2024 -Copt-level=3 \
            -Coverflow-checks=yes -Clto=thin -Ccodegen-units=16 -Csave-temps probe.rs -o search
    )
    python3 -B "$p/extract.py" "$out/$d"
done
cmp "$out/a/compiler.json" "$out/b/compiler.json"
cmp "$out/a/compiler.json" "$p/compiler.json"
rustc +1.95.0 --test --edition=2024 -Copt-level=3 -Coverflow-checks=yes "$p/probe.rs" -o "$out/synthetic"
"$out/synthetic" --test-threads=1
