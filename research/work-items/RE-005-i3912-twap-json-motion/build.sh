#!/bin/bash
set -eu
p=research/work-items/RE-005-i3912-twap-convert
out=$1
bash "$p/build.sh" "$out"
target=x86_64-unknown-linux-gnu
d="$out/$target/release/deps"
flags=(--target "$target" --edition=2021 -Copt-level=3 -Ccodegen-units=16
       -Coverflow-checks=on -Ldependency="$d" -Ldependency="$out/release/deps"
       --extern decimal="$out/libdecimal.rlib" --crate-type lib --emit=obj,llvm-ir)
for lib in serde serde_json rmp_serde node115_alt_trading_action_deserialize; do
    files=("$d/lib$lib"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$lib=${files[0]}")
done
mkdir "$out"/{separate,motion,thin}
for mode in separate motion thin; do
    case "$mode" in
        separate) extra=(-Clto=off -Cllvm-args=-simplifycfg-sink-common=false) ;;
        motion) extra=(-Clto=off -Cllvm-args=-simplifycfg-sink-common=false -Cpasses=mldst-motion) ;;
        thin) extra=(-Clto=thin -Cllvm-args=-sink-common-insts=true) ;;
    esac
    rustc +1.95.0 "${flags[@]}" "${extra[@]}" --out-dir "$out/$mode" "$p/twap.rs"
done
