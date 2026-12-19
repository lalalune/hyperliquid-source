#!/usr/bin/env bash
set -eu
out=${1:?fresh work directory}
[[ $out =~ ^work/[A-Za-z0-9_-]+$ ]]
mkdir "$out"
s=research/work-items/RE-002-node115-elf-json-struct-readers
q=research/work-items/RE-004-node115-priv-qty-visitors/harness/l/src/lib.rs
d=$out/probe
mkdir "$d"
cp -r "$s"/{src,Cargo.lock,Cargo.toml} "$d/"
sed -i 's@../RE-002-node115-elf-json-small-map@../../../research/work-items/RE-002-node115-elf-json-small-map@' "$d/Cargo.toml"
p=$d/src/second.rs
sed -i 's/Read<u64, 0x4217050>/qty::Sz/g;s/Read<u64, 0x4216900>/other::Sz/g' "$p"
for mod in qty other; do
 echo "mod $mod {" >> "$p"
 sed -n '3,72p' "$q" | sed 's/"u64", "",/"u64", SUFFIX,/;s/"i64", "",/"i64", SUFFIX,/;s/fn visit_seq</#[inline(always)] fn visit_seq</' >> "$p"
 cat >>"$p" <<'RS'
    const SUFFIX: &str = "";
    unsigned_qty!(sz, SzPriv, Sz);
    signed_qty!(szi, SziPriv, Szi);
    impl Sz {
        #[inline(never)]
        pub fn keep<T>() {
            std::hint::black_box(std::mem::size_of::<T>());
            std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
        }
    }
}
RS
done
cat >>"$p" <<'RS'
#[no_mangle]
pub fn keep_sizes() {
    std::hint::black_box([qty::Sz::keep::<u8> as *const (), other::Sz::keep::<u8> as *const ()]);
    std::hint::black_box(<qty::Szi as serde::Deserialize>::deserialize::<&mut super::Reader> as *const ());
}
RS
rustc +1.95.0 -Vv
RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc     -j3 --manifest-path "$d/Cargo.toml" --offline --locked --release --quiet     --target-dir "$out/second" --features second -- -Ccodegen-units=16 -Csave-temps -Clinker=true
mkdir "$out/second/objects"
ln "$out"/second/release/deps/json_struct_readers-*.json_struct_readers.*.rcgu.o "$out/second/objects/"
