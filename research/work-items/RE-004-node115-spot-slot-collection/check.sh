#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
out=$(mktemp -d work/spot-slots.XXXXXXXX)
sha256sum artifacts/node/115/hl-node
rustc +1.95.0 -Vv
python3 -c 'import capstone, elftools, platform; print(platform.python_version(), capstone.__version__, elftools.__version__)'
rustfmt +1.95.0 --edition 2021 --check "$p/"*.rs
for pass in a b; do
    dst="$out/$pass"
    mkdir "$dst"
    RUSTFLAGS="-C save-temps -Awarnings" cargo +1.95.0 build --offline --locked -j4 --release \
        --target x86_64-unknown-linux-gnu --target-dir "$dst" \
        --manifest-path research/work-items/RE-004-node115-spot-signal/harness/Cargo.toml -p tikv-jemallocator --quiet
    deps="$dst/x86_64-unknown-linux-gnu/release/deps"
    flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes)
    rustc +1.95.0 "${flags[@]}" --crate-type=rlib -Cembed-bitcode=yes -Ccodegen-units=4 "$p/sort.rs" --out-dir "$dst"
    crates=(--extern sort="$dst/libsort.rlib" -Ldependency="$deps" --extern "tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib)")
    build_probe() {
        rustc +1.95.0 "${flags[@]}" -Ccodegen-units=3 -Clto=thin -Csave-temps \
            -Cllvm-args=-inline-threshold=225 -Cllvm-args=-inlinehint-threshold=480 \
            -Cllvm-args=-inlinecold-threshold=0 "${crates[@]}" "$1" --out-dir "$2"
    }
    build_probe "$p/probe.rs" "$dst"
    python3 -B "$p/census.py" "$dst" "$@"
    python3 -B "$p/context.py" "$dst" >"$dst/context.json"
    cmp "$p/context.json" "$dst/context.json"
    set --
done
for obj in "$out/a"/probe.probe*.rcgu.o; do
    cmp "$obj" "$out/b/${obj##*/}"
    echo "identical ${obj##*/} $(sha256sum "$obj" | cut -d' ' -f1)"
done
rustc +1.95.0 "${flags[@]}" "${crates[@]}" --test "$p/probe.rs" -o "$out/tests"
"$out/tests" --test-threads=1
mkdir "$out/bad"
sed 's/order.reduce != 1/order.reduce != 0/' "$p/probe.rs" >"$out/bad/probe.rs"
build_probe "$out/bad/probe.rs" "$out/bad"
if python3 -B "$p/census.py" "$out/bad" >"$out/negative" 2>&1;then
    echo "accepted inverted exclusion" >&2
    exit 1
fi
grep '^ValueError: unmasked differences' "$out/negative"
