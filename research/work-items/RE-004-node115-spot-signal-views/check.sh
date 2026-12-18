#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-004-node115-spot
out=$(mktemp -d work/join.XXXXXXXX)
sha256sum artifacts/node/115/hl-node "$base-signal"/{compare.py,harness/l1/src/lib.rs} "$base-twap-placement"/{census.py,views.patch} "$base-twap-compiled"/harness/{src/lib.rs,Cargo.lock,Cargo.toml}
rustc +1.95.0 -Vv
python3 -c 'import platform, capstone, elftools; print(platform.python_version(), capstone.__version__, elftools.__version__)'
mkdir "$out/model"
cp -R "$base-twap-compiled/harness" "$out/model/"
h=$out/model/harness
patch -s --batch -F0 -d "$h" -p1 <"$base-twap-placement/views.patch"
patch -s --batch -F0 "$h/src/lib.rs" <"$p/local.patch"
sed '/^#\[cfg(test)\]/,$d; 1,3d' "$base-signal/harness/l1/src/lib.rs" >"$out/from.rs"
patch -s --batch -F0 -o "$out/signal.rs" "$out/from.rs" <"$p/signal.patch"
cat "$out/signal.rs" >>"$h/src/lib.rs"
sed -i '/^fn main()/,$d' "$h/probe/main.rs"
echo 'fn main() { twap_views::anchor(); }' >>"$h/probe/main.rs"
rustfmt +1.95.0 --edition 2021 --check "$h/src/lib.rs"
sha256sum "$h/src/lib.rs" "$h/probe/main.rs" | cut -d' ' -f1
for pass in a b; do
    dst="$out/$pass"
    RUSTFLAGS="-Csave-temps -Awarnings" cargo +1.95.0 build --offline --locked -j4 -q --release \
        --target x86_64-unknown-linux-gnu --target-dir "$dst" --manifest-path "$h/Cargo.toml"
    deps="$dst/x86_64-unknown-linux-gnu/release/deps"
    python3 -B "$p/join.py" "$deps" "$@"
    set --
done
for obj in "$out/a/x86_64-unknown-linux-gnu/release/deps"/view_probe*twap_views*rcgu.o.rcgu.o; do
    cmp "$obj" "$deps/${obj##*/}"
done
echo 'Two identical twap_views object sets'
cat "$p/fixtures.rs" >>"$h/src/lib.rs"
RUSTFLAGS="-Csave-temps -Awarnings" cargo +1.95.0 test --offline --locked -j4 -q --release --lib \
    --target x86_64-unknown-linux-gnu --target-dir "$dst" --manifest-path "$h/Cargo.toml" -- --test-threads=1
echo 'Completed both object checks and Rust tests'
