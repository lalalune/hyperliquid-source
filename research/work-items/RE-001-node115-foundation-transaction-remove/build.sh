#!/usr/bin/env bash
# Static ThinLTO probe. Keep allocator imports unresolved and never run the executable.
set -euo pipefail
p=$(dirname "$0")
root=${1:?fresh directory below work}
test ! -e "$root"
flags=(--edition=2024 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes)
rustc +1.95.0 -Vv
for mode in first second local; do
    d=$root/$mode
    mkdir -p "$d"
    cp "$p"/{main,bridge}.rs "$p/../RE-001-foundation-entry-2dba5e0/allocator.rs" "$d/"
    cp src/node115-base/src/l1_map.rs "$d/"
    (
        cd "$d"
        deps=()
        if [[ $mode = local ]]; then
            sed -i '/^extern crate bridge;/d' main.rs
        else
            rustc +1.95.0 "${flags[@]}" --crate-type=rlib --crate-name=bridge bridge.rs
            deps=(--extern bridge=libbridge.rlib -L .)
        fi
        rustc +1.95.0 "${flags[@]}" -Ccodegen-units=5 -Csymbol-mangling-version=v0 -Clto=thin \
            -Clink-arg=-Wl,--unresolved-symbols=ignore-all --crate-name=probe main.rs "${deps[@]}" -Csave-temps
    )
done
