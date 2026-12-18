#!/usr/bin/env bash
set -euo pipefail
# Keep the locked dependency build and the namedOutcomes compiler options.
base=$1
root=$2
here=$(dirname "$0")
mkdir "$root"
cp "$here/main.rs" "$root/main.rs"
sed '/^enc=/a sed -i "319s/fn serialize_element/#[inline(always)] fn serialize_element/;335s/fn end/#[inline(never)] fn end/" "$enc"' \
    "$here/../RE-005-i3912-named-outcomes/build.sh" >"$root/build.sh"
for mode in first repeat scalar sides strings; do
    cp "$here/main.rs" "$root/main.rs"
    case "$mode" in
        sides) sed -i 's/\[Text; 2\]/(Text, Text)/g' "$root/main.rs" ;;
        strings) sed -i 's/fraction: Text/fraction: String/;s/details: Text/details: String/' "$root/main.rs" ;;
    esac
    variant=pairs
    if [[ $mode == scalar ]]; then variant=scalar; fi
    bash "$root/build.sh" "$base" "$root/$mode" "$variant"
done
