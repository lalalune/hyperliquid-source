#!/bin/bash
set -euo pipefail
dest=${1:?output directory under work}
mkdir "$dest"
cp "$(dirname "$0")/probe.rs" "$dest/main.rs"
rustc +1.95.0 --edition=2024 --crate-name history -Copt-level=3 -Coverflow-checks=yes \
    -Clto=thin -Ccodegen-units=5 -Clinker=true -Csave-temps --out-dir "$dest" "$dest/main.rs"
