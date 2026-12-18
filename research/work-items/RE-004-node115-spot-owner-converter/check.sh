#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
src=research/work-items/RE-004-node115-spot-slot-collection
out=$(mktemp -d work/spot-owner.XXXXXXXX)
sha256sum artifacts/node/115/hl-node "$src/probe.rs" "$src/sort.rs" tools/x86_115.py
rustc +1.95.0 -Vv
python3 -c 'import capstone, elftools, platform; print(platform.python_version(), capstone.__version__, elftools.__version__)'
patch --batch -s -F0 -o "$out/probe.rs" "$src/probe.rs" <"$p/converter.patch"
rustfmt +1.95.0 --edition 2021 --check "$out/probe.rs"
sha256sum "$out/probe.rs" | cut -d' ' -f1
for pass in a b; do
    dst="$out/$pass"
    mkdir "$dst"
    RUSTFLAGS="-C save-temps -Awarnings" cargo +1.95.0 build --offline --locked -j4 --release \
        --target x86_64-unknown-linux-gnu --target-dir "$dst" \
        --manifest-path research/work-items/RE-004-node115-spot-signal/harness/Cargo.toml -p tikv-jemallocator --quiet
    deps="$dst/x86_64-unknown-linux-gnu/release/deps"
    flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes)
    rustc +1.95.0 "${flags[@]}" --crate-type=rlib -Cembed-bitcode=yes -Ccodegen-units=4 "$src/sort.rs" --out-dir "$dst"
    crates=(--extern sort="$dst/libsort.rlib" -Ldependency="$deps" --extern "tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib)")
    build_probe() {
        rustc +1.95.0 "${flags[@]}" -Ccodegen-units=3 -Clto=thin -Csave-temps \
            -Cllvm-args=-inline-threshold=225 -Cllvm-args=-inlinehint-threshold=480 \
            -Cllvm-args=-inlinecold-threshold=0 "${crates[@]}" "$1" --out-dir "$2"
    }
    if [[ $pass == a ]]; then
        mkdir "$out/old"
        build_probe "$src/probe.rs" "$out/old"
        python3 -B "$p/compare.py" "$out/old" old
    fi
    build_probe "$out/probe.rs" "$dst"
    python3 -B "$p/compare.py" "$dst" comparison
done
for obj in "$out/a"/probe.probe*.rcgu.o; do
    cmp "$obj" "$out/b/${obj##*/}"
    echo "identical ${obj##*/} $(sha256sum "$obj" | cut -d' ' -f1)"
done
rustc +1.95.0 "${flags[@]}" "${crates[@]}" --test "$out/probe.rs" -o "$out/tests"
"$out/tests" --test-threads=1
