#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
base=$1
d=$base/x86_64-unknown-linux-gnu/release/deps
out=$2
mkdir "$out"
one() { test "$#" = 1 && test -f "$1" && echo "$1"; }
cp "$p/profile.rs" "$out/main.rs"
cp "$p/validator.rs" "$out/"
sed -e '/^\/\/\/ Writes a big-endian integer/,$d' -e '/^pub fn to_hex_raw/i#[inline(never)]' \
    src/node115-alt-trading-action-serialize/src/hex.rs >"$out/hex.rs"
flags=(--remap-path-prefix="$out"=profile --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes
       -L dependency="$base/release/deps" -L dependency="$d"
       --extern serde="$(one "$d"/libserde-*.rlib)" --out-dir "$out")
units=3
use_hex=no
rmp_flags=()
case "$3" in
    narrow) sed -i "/let mut z: Vec<()>/,/black_box(large);/d" "$out/main.rs" ;;
    six) units=6 ;;
    wrapped) sed -i 's/: String,/: UnvalidatedString,/g' "$out/validator.rs" ;;
    address|checked|small|align16|align32|marker|ipv4|apart)
        use_hex=yes
        sed -i 's/^mod hex;/use impl_serde::serialize as hex;/' "$out/main.rs"
        case "$3" in
            align16|align32|marker|ipv4|apart)
                alignment=32
                if [ "$3" = align16 ]; then alignment=16; fi
                cat >>"$out/main.rs" <<EOF
#[repr(align($alignment))]
struct Block([u8; 32]);
EOF
                sed -i '/^    black_box(large);/a\    let mut blocks: Vec<Block> = black_box(Vec::new()); blocks.reserve(black_box(2)); black_box(blocks);' "$out/main.rs"
                ;;
        esac
        if [ "$3" != small ]; then
            sed -i '/^    black_box(words);/a\    black_box(write::<(i64, i16, f64, f32, i32, u32, u16, u8, Option<String>, (), Vec<Vec<u8>>)> as fn(_, _) -> _);' "$out/main.rs"
        fi
        ;;
    full|stock) ;;
    *) exit 2 ;;
esac
if [ "$3" = stock ]; then
    lib=$(one "$d"/librmp_serde-*.rlib)
else
    rmp=$(one "$d"/librmp-*.rlib)
    case "$3" in
        align16|align32|marker|ipv4|apart)
            cp -r src/node115-db/vendor/rmp-0.8.14 "$out/rmp"
            enc=$out/rmp/src/encode/mod.rs
            sed -i '/^fn write_marker/i#[inline]' "$enc"
            if [ "$3" = ipv4 ] || [ "$3" = apart ]; then
                units=16
                python3 -B "$p/ip_model.py" "$out" "$3"
                sed -i '/^pub fn write_map_len/i#[inline]' "$enc"
            elif [ "$3" != marker ]; then
                sed -i '/^pub fn write_\(array_len\|map_len\)</i#[inline]' "$enc"
            fi
            rustc +1.95.0 "${flags[@]}" --crate-name rmp --crate-type rlib -Cembed-bitcode=yes \
                --cfg 'feature="std"' --cfg 'feature="default"' \
                --extern byteorder="$(one "$d"/libbyteorder-*.rlib)" \
                --extern num_traits="$(one "$d"/libnum_traits-*.rlib)" \
                --extern paste="$(one "$base"/release/deps/libpaste-*.so)" "$out/rmp/src/lib.rs"
            rmp=$out/librmp.rlib
            rmp_flags=(-L dependency="$out" --extern rmp="$rmp")
            ;;
    esac
    cp -r src/node-runtime/vendor/rmp-serde-1.3.0/{src,README.md} "$out/"
    sed -i '/^    fn serialize_bool(self, v: bool)\|^    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>/i\    #[inline(never)]' "$out/src/encode.rs"
    if [ "${#rmp_flags[@]}" != 0 ] && [ "$3" != ipv4 ] && [ "$3" != apart ]; then
        sed -i '580,750{ /^    fn serialize_tuple(/i\    #[inline(never)]
        }' "$out/src/encode.rs"
    fi
    rustc +1.95.0 "${flags[@]}" --crate-name rmp_serde --crate-type rlib -Cembed-bitcode=yes \
        --extern byteorder="$(one "$d"/libbyteorder-*.rlib)" \
        --extern rmp="$rmp" "$out"/src/lib.rs
    lib=$out/librmp_serde.rlib
fi
extra=()
if [ "$use_hex" = yes ]; then
    overflow=no
    if [ "$3" = checked ]; then overflow=yes; fi
    rustc +1.95.0 "${flags[@]}" --crate-name impl_serde --crate-type rlib -Cembed-bitcode=yes \
        -Coverflow-checks="$overflow" --cfg 'feature="std"' \
        src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0/src/lib.rs
    extra=(--extern impl_serde="$out/libimpl_serde.rlib")
fi
rustc +1.95.0 "${flags[@]}" "${extra[@]}" --crate-name vprofile -Clto=thin -Ccodegen-units="$units" -A dead_code \
    -Csave-temps -Cllvm-args=-threads=4 "${rmp_flags[@]}" \
    --extern tikv_jemallocator="$(one "$d"/libtikv_jemallocator-*.rlib)" \
    --extern rmp_serde="$lib" "$out/main.rs"
