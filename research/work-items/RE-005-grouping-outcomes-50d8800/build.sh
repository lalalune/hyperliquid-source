#!/usr/bin/env bash
set -euo pipefail
base=$1
root=$2
here=$(dirname "$0")
mkdir "$root"
sed -e 's/first repeat marker vec tree children/first repeat vec copy/' \
    -e '/^    vec) /a\    copy) sed -i "/^        let group=match/,/^        };/c\\        let group = self.0;" "$out/main.rs"; sed -i "/^enum Grouping {/,/^}/cstruct Grouping(GroupingSerde);" "$out/main.rs" ;;' \
    "$here/../RE-005-outcome-fallible-50c0580/build.sh" >"$root/build.sh"
cp "$here/main.rs" "$root/main.rs"
bash "$root/build.sh" "$base" "$root/build"
sed -e 's/codegen-units=3/codegen-units=2/' \
    -e '/^enc=/a sed -i "319s/fn serialize_element/#[inline(always)] fn serialize_element/;335s/fn end/#[inline(never)] fn end/" "$enc"' \
    "$here/../RE-005-i3912-named-outcomes/build.sh" >"$root/owned.sh"
sed 's/Serializer<\&mut rmp_serde::encode::FallibleWriter>/Serializer<Vec<u8>>/' "$here/main.rs" >"$root/main.rs"
for mode in owned again; do
    bash "$root/owned.sh" "$base" "$root/build/$mode" pairs
done
