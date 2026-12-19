#!/usr/bin/env bash
# Based on RE-010-i3925-vaults-ntl-json. Only emit offline object files.
set -eu
out=$1
[[ "$out" =~ ^work/[a-zA-Z0-9_-]+$ ]]
mkdir "$out"
s=research/work-items/RE-002-node115-elf-json-struct-readers
q=research/work-items/RE-004-node115-priv-qty-visitors
d="$out/probe"
mkdir "$d"
cp -r "$s"/{src,Cargo.lock,Cargo.toml} "$d/"
sed -i 's@../RE-002-node115-elf-json-small-map@../../../research/work-items/RE-002-node115-elf-json-small-map@;s@node-runtime/vendor/serde_json-@global-constants/vendor/serde_json-@;s/1\.0\.154/1.0.152/g' "$d"/{Cargo.toml,Cargo.lock}
export RUSTFLAGS="-Csymbol-mangling-version=v0 --remap-path-prefix=$PWD/src/global-constants/vendor/serde_json-1.0.152=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
rustc +1.95.0 -Vv
for k in first second; do
    p="$d/src/$k.rs"
    flags=()
    sed -i -E 's/Read<u64, 0x(25decf0|46a6d80)>/qty::Ntl/g;s/Read<u64, 0x(26fd6c0|369cc10)>/wei::Wei/g;s/Read<u64, 0x(269d730|269de40)>/size::Sz/g;s/Read<u64, 0x46a8200>/big::BigNtl/g' "$p"
    echo 'mod qty {' >>"$p"
    sed -n '3,39p' "$q/harness/l/src/lib.rs" >>"$p"
    # Retain one empty suffix argument for the Expected formatter.
    sed -i 's/"u64", "", stringify!/"u64", SUFFIX, stringify!/' "$p"
    cat >>"$p" <<'RS'
    const SUFFIX: &str = "";
    unsigned_qty!(ntl, NtlPriv, Ntl);
    use std::{io, ptr::drop_in_place, hint::black_box};
RS
    if [[ "$k" = first ]]; then
        cat >>"$p" <<'RS'
    impl Ntl {
        #[inline(never)]
        pub unsafe fn one<T>(p: *mut io::Error) {
            black_box(size_of::<T>());
            drop_in_place(p);
        }
        #[inline(never)]
        pub unsafe fn two<T>(p: *mut [io::Error; 2]) {
            black_box(size_of::<T>());
            drop_in_place(p);
        }
    }
}
#[no_mangle]
pub fn keep_ntl_io() {
    std::hint::black_box([qty::Ntl::one::<u8> as *const (), qty::Ntl::two::<u8> as *const ()]);
}
RS
    else
        flags=(--features second)
        cat >>"$p" <<'RS'
    impl Ntl {
        #[inline(never)]
        pub fn one<T>(p: *mut io::Error) {
            black_box(size_of::<T>());
            black_box(drop_in_place::<io::Error> as unsafe fn(_));
            black_box(p);
        }
    }
}
#[no_mangle]
pub fn keep_ntl_io() {
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
    std::hint::black_box([qty::Ntl::one::<u8> as *const ()]);
}
RS
    fi
    sed -n '/^mod qty {$/,$p' "$p" > "$out/model"
    for entry in wei:Wei size:Sz big:BigNtl; do
        name=${entry%:*}
        ty=${entry#*:}
        sed "s/\\bqty\\b/$name/g;s/Ntl/$ty/g;s/keep_ntl_io/keep_${name}_io/g" "$out/model" >>"$p"
    done
    CARGO_INCREMENTAL=0 cargo +1.95.0 rustc -j2 --manifest-path "$d/Cargo.toml" --offline --locked --release --quiet \
        --target-dir "$out/$k" "${flags[@]}" -- -Ccodegen-units=16 -Csave-temps -Clinker=true
done
