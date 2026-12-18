#!/usr/bin/env bash
set -eu
# Run from the repository root with an unused work/ subdirectory.
out="${1:?supply a new path under work/}"
[[ "$out" =~ ^work/[A-Za-z0-9_-]+$ ]]
mkdir "$out"
s=research/work-items/RE-002-node115-elf-json-struct-readers
q=research/work-items/RE-004-node115-priv-qty-visitors
d="$out/probe"
mkdir "$d"
cp -r "$s"/{src,Cargo.lock,Cargo.toml} "$d/"
sed -i 's@../RE-002-node115-elf-json-small-map@../../../research/work-items/RE-002-node115-elf-json-small-map@' "$d/Cargo.toml"
rustc +1.95.0 -Vv
for k in first second; do
    p="$d/src/$k.rs"
    flags=()
    # Replace all uses of either reader in its respective model.
    sed -i -E 's/Read<u64, 0x(25decf0|46a6d80)>/qty::Ntl/g;s/Read<u64, 0x(25e0210|46a8910)>/usdc::UsdcNtl/g' "$p"
    test "$(grep -Ec '(qty::Ntl|usdc::UsdcNtl),' "$p")" = 7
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
    sed -n '/^mod qty {$/,$p' "$p" | sed 's/\bqty\b/usdc/g; s/\bNtl\b/UsdcNtl/g; s/keep_ntl_io/keep_usdc_io/g' > "$out/$k.rs"
    cat "$out/$k.rs" >>"$p"
    RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc \
        -j3 --manifest-path "$d/Cargo.toml" --offline --locked --release --quiet \
        --target-dir "$out/$k" "${flags[@]}" -- -Ccodegen-units=16 -Csave-temps -Clinker=true
done
for k in first second; do
    mkdir "$out/$k/objects"
    ln "$out/$k"/release/deps/json_struct_readers-*.json_struct_readers.*.rcgu.o "$out/$k/objects/"
done
