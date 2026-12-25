#!/usr/bin/env bash
# Run at repository root. Only the new synthetic test harness is executed.
set -euo pipefail
p=research/work-items/RE-007-risk-ratio-115
w=work/risk-ratio
s=src/node115-risk-initial-shortfall
export CARGO_INCREMENTAL=0
mkdir -p "$w"
rustc +1.95.0 -Vv
toolroot=$(rustc +1.95.0 --print sysroot)
hash=$(rustc +1.95.0 -Vv | awk '/commit-hash:/{print $2}')
test "$hash" = 59807616e1fa2540724bfbac14d7976d7e4a3860
cargo +1.95.0 -V
rustfmt +1.95.0 --edition 2021 --check "$p"/{amounts,collector}.rs
for i in a b; do
    out="$w/deps-$i"
    CARGO_HOME="$PWD/$out/home" cargo +1.95.0 build --offline --locked --release -j1 \
        --manifest-path "$s/Cargo.toml" --target-dir "$out" -p tikv-jemallocator \
        >"$w/deps-$i-build.log" 2>&1 || { tail -50 "$w/deps-$i-build.log"; exit 1; }
    dep="$out/release/deps"
    alloc=("$dep"/libtikv_jemallocator-*.rlib)
    test "${#alloc[@]}" -eq 1
    d="$w/rebuild-$i"
    mkdir -p "$d"
    flags=(--remap-path-prefix="$toolroot/lib/rustlib/src/rust=/rustc/$hash"
           --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 -Cembed-bitcode=yes
           -Ldependency="$dep" -Ldependency="$d")
    lib=(rustc +1.95.0 "${flags[@]}" --out-dir "$d" --crate-type=rlib)
    "${lib[@]}" --crate-name book "$s/book/src/lib.rs"
    book=(--extern book="$d/libbook.rlib")
    "${lib[@]}" -Ccodegen-units=4 --crate-name rows "$s/rows/src/lib.rs" "${book[@]}"
    "${lib[@]}" --crate-name ntl_share_qtys src/node115-risk-ntl-share/qtys/src/lib.rs
    "${lib[@]}" "$p/amounts.rs" "${book[@]}"
    build=(rustc +1.95.0 "${flags[@]}" "${book[@]}"
           --extern tikv_jemallocator="${alloc[0]}" --extern rows="$d/librows.rlib"
           --extern amounts="$d/libamounts.rlib" --extern ntl_share_qtys="$d/libntl_share_qtys.rlib"
           -Clto=thin -Cllvm-args=-threads=1)
    "${build[@]}" --out-dir "$d" "$p/collector.rs" -Csave-temps
done
"${build[@]}" --out-dir "$d" "$p/collector.rs" --test --crate-name fixtures -Csave-temps
"$d/fixtures" --test-threads=1
# Test the broader classifier used by a different margin calculation.
mkdir -p "$w/mode"
sed 's/p.leverage.mode == 0/p.leverage.mode != 1/' "$p/collector.rs" >"$w/mode/collector.rs"
"${build[@]}" --out-dir "$w/mode" "$w/mode/collector.rs" -Csave-temps
python3 -B research/work-items/RE-007-node115-notional-collector/verify.py
python3 -B "$p/replay.py" --rebuild "$@"
