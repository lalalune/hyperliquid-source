#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-007-risk-pools-115
out=${1:?pass a fresh build directory under work}
[[ "$out" == work/* || "$out" == "$PWD/work/"* ]]
[[ ! -e "$out" ]]
mkdir -p "$out"/{a,b,ordinary}
cache=${CARGO_TARGET_DIR:-"$out/cache"}
manifest=src/node115-risk-question-template/Cargo.toml
wei=research/work-items/RE-004-node115-wei-ref-debug/harness/wei.rs
echo 'RE-007 #3916 Linux x86-64 node #115'
printf 'bash %s/run.sh %s\n' "$p" "${out#"$PWD/"}"
sha256sum artifacts/node/115/hl-node "$manifest" "${manifest%toml}lock" "$wei" "$p"/{spot.rs,tests.rs}
rustc +1.95.0 -Vv
cargo +1.95.0 -V
echo 'cargo +1.95.0 build --manifest-path src/node115-risk-question-template/Cargo.toml --release --locked --offline -j1 -p tikv-jemallocator'
cargo +1.95.0 build --manifest-path "$manifest" --release --locked --offline -j1 -p tikv-jemallocator --target-dir "$cache" >"$out/allocator.log" 2>&1 || { cat "$out/allocator.log" >&2; exit 1; }
grep -E '^warning:' "$out/allocator.log" | sort -u || true
deps="$cache/release/deps"
allocator=("$deps"/libtikv_jemallocator-*.rlib)
[[ ${#allocator[@]} == 1 && -f ${allocator[0]} ]]
common=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1)
flags=("${common[@]}" -Ldependency="$deps" --extern "tikv_jemallocator=${allocator[0]}" "$p/spot.rs")
echo 'rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1'
echo 'wei.rs --crate-type=rlib --emit=obj,link'
echo 'spot.rs --extern wei --extern tikv_jemallocator --emit=obj,link -Clink-arg=-Wl,--emit-relocs'
for i in a b; do
    rustc "${common[@]}" --crate-type=rlib --emit=obj,link --out-dir "$out/$i" "$wei"
    rustc "${flags[@]}" --extern "wei=$out/$i/libwei.rlib" --emit=obj,link \
        -Clink-arg=-Wl,--emit-relocs --out-dir "$out/$i"
done
flags+=(--extern "wei=$out/a/libwei.rlib")
rustc "${flags[@]}" --emit=obj --cfg unordered --out-dir "$out/ordinary"
for cfg in regular ordinary; do
    testflags=()
    if [[ "$cfg" == ordinary ]]; then testflags=(--cfg unordered); fi
    rustc "${flags[@]}" "${testflags[@]}" --test -o "$out/$cfg-tests"
    echo "running rebuilt $cfg fixtures"
    "$out/$cfg-tests" --test-threads=1
done
python3 -B "$p/check.py" "$out" "${@:2}"
