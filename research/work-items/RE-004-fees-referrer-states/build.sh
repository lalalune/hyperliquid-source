#!/bin/bash
set -eo pipefail
p=$(dirname "$0")
d=work/fees-referrer-states
src=research/work-items/RE-004-i3908-p02g-order-core-pretty/harness/l/src/l1_map.rs
mkdir -p "$d"
rustc +1.95.0 -Vv
cp "$p/state.rs" "$d/user.rs"
sed -n '/^include!/,/^fn main()/{ /^fn main()/!p; }' \
    research/work-items/RE-004-fees-referrer-row/referrer.rs | \
    sed 's|"../RE-|"../../research/work-items/RE-|' >>"$d/user.rs"
for run in a b plain; do
    out=$d/$run
    mkdir -p "$out"
    deps=$run
    if [ "$run" = plain ]; then
        deps=b
        cp "$src" "$d/l1_map.rs"
    else
        sed 's/^    fn size_hint/    #[inline] fn size_hint/' "$src" >"$d/l1_map.rs"
        test "$(grep -Fc '#[inline] fn size_hint' "$d/l1_map.rs")" = 2
    fi
    libs=work/fees-row-hex/libs-$deps/release/deps
    args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs" -Ccodegen-units=16
          --cfg 'feature="inline-maps"' --crate-name user -Csymbol-mangling-version=v0 -A dead_code)
    for dep in serde chrono tikv_jemallocator hex_text; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        args+=(--extern "$dep=${files[0]}")
    done
    args+=(--extern rmp_serde="work/fees-users-seq/$deps/librmp_serde.rlib")
    rustc +1.95.0 "${args[@]}" -Clto=thin -Csave-temps -Cllvm-args=-inline-threshold=200 \
        -Cllvm-args=-inlinecold-threshold=120 -Cllvm-args=-unswitch-threshold=150 \
        --out-dir "$out" "$d/user.rs"
    echo "$run"
    nm -SC "$out"/user.user.*.o | grep ' T .*collect_seq.*maps::Iter'
    if [ "$run" = b ]; then
        rustc +1.95.0 "${args[@]}" --test "$d/user.rs" -o "$d/tests"
        "$d/tests" --test-threads=1 | sed -e 's/; finished in .*//' -e '/^$/d'
    fi
done
