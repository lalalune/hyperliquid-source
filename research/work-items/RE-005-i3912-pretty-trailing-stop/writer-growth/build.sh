#!/usr/bin/env bash
set -euo pipefail
d=research/work-items/RE-005-i3912-pretty-trailing-stop
out=${1:?fresh directory under work}
mode=${2:?sizes or wide}
mkdir "$out" "$out/ordinary"
base=work/i3912fresh
target=x86_64-unknown-linux-gnu
dep="$base/deps/$target/release/deps"
host="$base/deps/release/deps"
case "$mode" in
    sizes) ;;
    wide) cat >"$out/roots" <<'RS'
    #[repr(align(32))] struct Wide(#[allow(dead_code)] u8);
    black_box(Vec::<Wide>::reserve as fn(&mut Vec<Wide>, usize));
RS
    ;;
    *) exit 2 ;;
esac
cat >>"$out/roots" <<'RS'
    black_box(Vec::<()>::reserve as fn(&mut Vec<()>, usize));
    black_box(Vec::<[u8; 1025]>::reserve as fn(&mut Vec<[u8; 1025]>, usize));
RS
sed "/black_box(Vec::<u64>/r $out/roots" "$d/driver.rs" > "$out/ordinary/driver.rs"
rustc +1.95.0 --version
sha256sum "$out/ordinary/driver.rs"
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" \
    -L "dependency=$dep" -Clto=thin -Csave-temps --crate-name tagged_arm_rmp \
    --extern "serde_json=$base/json/libserde_json.rlib" --extern "serde=$base/serde/libserde.rlib" \
    --extern tikv_jemallocator=$(echo "$dep"/libtikv_jemallocator-*.rlib) -L "dependency=$host" \
    --out-dir "$out/ordinary" "$out/ordinary/driver.rs" -Ccodegen-units=2 -Cllvm-args=-inlinehint-threshold=225
