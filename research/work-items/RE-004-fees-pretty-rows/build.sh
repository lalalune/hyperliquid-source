#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
p=research/work-items/RE-004-fees-pretty-rows
d=work/fees-pretty-rows
h=research/work-items/RE-004-node115-token-info-writers/harness
mkdir -p "$d"
rustc +1.95.0 -Vv
for run in a b; do
    deps=work/fees-day-pretty/$run
    cargo +1.95.0 build --offline --locked -j3 --release -p token_info_bin \
        --manifest-path "$h/Cargo.toml" --target-dir "$deps" >"$d/$run.log" 2>&1
    libs=$deps/release/deps
    args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs")
    for dep in serde serde_json tikv_jemallocator chrono rmp_serde; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        args+=(--extern "$dep=${files[0]}")
    done
    for ty in referrer user; do
        limit=200
        if [ "$ty" = user ]; then limit=400; fi
        root=$d/$run/$ty
        src="$p/../RE-004-fees-$ty-row/$ty.rs"
        mkdir -p "$root"
        rustc +1.95.0 "${args[@]}" --crate-name user -Ccodegen-units=16 -Clto=thin \
            -Cllvm-args=-inline-threshold=200 -Csymbol-mangling-version=v0 -Cllvm-args=-inlinecold-threshold=120 \
            -Cllvm-args=-unswitch-threshold=150 -Cllvm-args=-import-instr-limit=$limit \
            -Csave-temps --out-dir "$root" "$src"
        nm -SC "$root"/user.user.*.o | grep -E ' T .*([:]Referrer|[:]FeeRow) as serde_core.*>::serialize::<&mut serde_json'
    done
done
# Reuse the original fixtures without changing either comparison source.
for ty in referrer user; do
    src=$p/../RE-004-fees-$ty-row/$ty.rs
    case $ty in
        referrer) anchor='for named in'; keys='"c", "n", "s", "b", "n_per_bucket"' ;;
        user) anchor='let mut a = rmp_serde'; keys='"r", "F", "m", "l", "T"' ;;
    esac
    sed -e 's|"../RE-|"../../research/work-items/RE-|' \
        -e "/$anchor/i check_pretty(\&row, [$keys], mask as u32);" "$src" >"$d/$ty.rs"
    cat "$p/check.rs" >>"$d/$ty.rs"
    rustc +1.95.0 "${args[@]}" --test "$d/$ty.rs" -o "$d/$ty-tests"
    "$d/$ty-tests" --test-threads=1 tests:: | sed -e 's/; finished in .*//' -e '/^$/d'
done
