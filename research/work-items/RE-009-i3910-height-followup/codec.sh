#!/bin/bash
# Build the same two vendored crates with a single optional inlining hint.
set -euo pipefail
support=$(cd "$1" && pwd)
mkdir "$2"
out=$(cd "$2" && pwd)
rebuild="$out/evm/release/deps"
mkdir -p "$rebuild"
ln -s "$support/deps" "$out/deps"
for f in "$support"/evm/release/deps/lib*.{rlib,so}; do
    case ${f##*/} in librmp-*.rlib|librmp_serde-*.rlib) continue ;; esac
    ln -s "$f" "$rebuild/"
done
cp -R src/node115-db/vendor/rmp-0.8.14 "$out/rmp"
src="$out/rmp/src/encode"
case "${3:-marker}" in
    marker)
        test "$(grep -c '^fn write_marker<' "$src/mod.rs")" = 1
        sed -i '/^fn write_marker</s/^/#[inline] /' "$src/mod.rs"
        ;;
    byte)
        test "$(grep -c '^pub fn write_u8<' "$src/uint.rs")" = 1
        sed -i '/^pub fn write_u8</s/^/#[inline(never)] /' "$src/uint.rs"
        ;;
    original) ;;
    *) exit 2 ;;
esac
(cd "$src" && sha256sum mod.rs uint.rs)
flags=(+1.95.0 --edition=2021 --crate-type=rlib -Ccodegen-units=16 -Clinker-plugin-lto
    -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=1 --cap-lints=allow
    -L "dependency=$rebuild" --out-dir "$rebuild" -Cextra-filename=-height)
function dependency {
    local -a matches=("$rebuild"/lib"$1"-*."${2:-rlib}")
    [[ ${#matches[@]} == 1 && -f ${matches[0]} ]]
    printf '%s' "$1=${matches[0]}"
}
rustc "${flags[@]}" --crate-name rmp --cfg 'feature="default"' --cfg 'feature="std"' \
    --extern "$(dependency num_traits)" --extern "$(dependency byteorder)" --extern "$(dependency paste so)" \
    "$out/rmp/src/lib.rs"
rustc "${flags[@]}" --crate-name rmp_serde --extern "$(dependency rmp)" --extern "$(dependency byteorder)" \
    --extern "$(dependency serde)" src/node-runtime/vendor/rmp-serde-1.3.0/src/lib.rs
