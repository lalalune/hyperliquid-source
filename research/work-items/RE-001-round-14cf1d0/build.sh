#!/bin/bash
set -eu
packet=$(dirname "$0")
root=$(mktemp -d work/quorum-keys.XXXXXXXX)
for side in first second; do
    dir=$root/$side
    mkdir "$dir"
    cp "$packet/probe.rs" "$dir/"
    sed '/^[[:space:]]*\.copied()/d; s/filter(|v|/filter(|\&v|/' "$dir/probe.rs" >"$dir/borrowed.rs"
    for variant in probe borrowed; do
        rustc +1.95.0 --edition=2024 --crate-name quorum -Copt-level=3 -Coverflow-checks=yes \
            -Ccodegen-units=2 -Clto=thin -Clink-arg=-Wl,--emit-relocs \
            "$dir/$variant.rs" -o "$dir/$variant"
    done
done
echo "$root"
