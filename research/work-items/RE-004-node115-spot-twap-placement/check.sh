#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-004-node115-spot-twap-compiled
out=$(mktemp -d work/spot-views.XXXXXXXX)
mkdir "$out/probe"
cp -R "$base/harness" "$out/probe/"
manifest="$out/probe/harness"
sha256sum artifacts/node/115/hl-node "$base/compare.py" "$base/harness"/{src/lib.rs,probe/main.rs,Cargo.toml,Cargo.lock}
rustc +1.95.0 -Vv
python3 -c 'import capstone, elftools, platform; print(platform.python_version(), capstone.__version__, elftools.__version__)'
patch --batch -s -F0 -d "$manifest" -p1 <"$p/views.patch"
rustfmt +1.95.0 --edition 2021 --check "$manifest/src/lib.rs"
sha256sum "$manifest/src/lib.rs" | cut -d' ' -f1
for pass in a b; do
    CARGO_TARGET_DIR="$PWD/$out/$pass" RUSTFLAGS="-Csave-temps -Awarnings"         cargo +1.95.0 build --offline --locked -q -j4 --target x86_64-unknown-linux-gnu         --release --manifest-path "$manifest/Cargo.toml"
    deps="$out/$pass/x86_64-unknown-linux-gnu/release/deps"
    python3 -B "$p/census.py" "$deps" "${@}"
    set --
done
for obj in "$out/a/x86_64-unknown-linux-gnu/release/deps"/view_probe*twap_views*rcgu.o.rcgu.o; do
    cmp "$obj" "$deps/${obj##*/}"
    echo "identical ${obj##*/} $(sha256sum "$obj" | cut -d' ' -f1)"
done
