#!/bin/bash
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
dir=$(mktemp -d "$PWD/work/indexmap.XXXXXX")
trap 'rm -rf "$dir"' EXIT
(
cd "$dir"
sha256sum -c <<'PINS'
5443807d6dff69373d433ab9ef5378ad8df50ca6298caf15de6e52e24aaf54d5  ../eq.crate
bf151400ff0baff5465007dd2f3e717f3fe502074ca563069ce3a6629d07b289  ../hb.crate
fe4cd85333e22411419a0bcae1297d25e58c9443848b11dc6a86fefe8c78a661  ../im.crate
PINS
for archive in ../{eq,hb,im}.crate; do tar -xf "$archive"; done
rustc +1.95.0 -V
compile() { rustc +1.95.0 -O -Coverflow-checks=yes --crate-type=rlib -L . "$@"; }
compile --crate-name equivalent equivalent-1.0.1/src/lib.rs
compile --edition=2021 --crate-name hashbrown hashbrown-0.15.2/src/lib.rs
compile --edition=2021 --crate-name indexmap indexmap-2.10.0/src/lib.rs --cfg 'feature="std"' --extern equivalent=libequivalent.rlib --extern hashbrown=libhashbrown.rlib
cp "$packet/probe.rs" example.rs
probe() {
    rustc +1.95.0 -O -Coverflow-checks=yes --edition=2021 -L . --extern indexmap=libindexmap.rlib example.rs "$@"
}
probe -Clto=thin -Csave-temps
probe --test -o cases
./cases --quiet | grep 'test result:' | cut -d';' -f1-2
)
python3 "$packet/verify.py" "$dir"
