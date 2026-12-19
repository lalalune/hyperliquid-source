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
sed -i 's@../RE-002-node115-elf-json-small-map@../../../research/work-items/RE-002-node115-elf-json-small-map@;s@node-runtime/vendor/serde_json-@global-constants/vendor/serde_json-@;s/1\.0\.154/1.0.152/g' "$d"/{Cargo.toml,Cargo.lock}
rustc +1.95.0 -Vv
for k in first; do
    p="$d/src/$k.rs"
    # Replace all uses of either reader in its respective model.
    sed -i -E 's/Read<NonZeroValue, 0x(269c160|3f0f350)>/qty::Px/g;s/Read<NonZeroValue, 0x(269c7a0|3f0fac0)>/other::OtherPx/g' "$p"
    test "$(grep -Ec '(qty::Px|other::OtherPx),' "$p")" -ge 1
    echo 'mod qty {' >>"$p"
    sed -n '3,6p;74,108p' "$q/harness/l/src/lib.rs" >>"$p"
    echo 'impl Default for Px { fn default() -> Self { Self::from_one() } }' >>"$p"
    sed -i '/pub struct \$private(std::num::NonZeroU64);/a\        impl super::$public { pub fn from_one() -> Self { Self($private(std::num::NonZeroU64::MIN)) } }' "$p"
    sed -i '/^        impl.*Deserialize.*for \$private/i\        #[inline(never)] pub fn negative<E: de::Error>(v: \&i64) -> Result<u64, E> { Err(E::custom(format!("invalid value {} for {} converting to intermediate u64 when visiting i64", *v, stringify!($private)))) }\n        #[inline(never)] pub fn zero<E: de::Error>(v: \&u64) -> Result<$private, E> { Err(E::custom(format!("invalid value {} for {} when visiting i64", *v, stringify!($private)))) }' "$p"
    sed -i '/let v = u64::try_from/c\                        let v = u64::try_from(v).or_else(|_| negative(\&v))?;' "$p"
    sed -i '/NonZeroU64::new(v).map_or_else/c\                        std::num::NonZeroU64::new(v).map_or_else(|| zero(\&v), |v| Ok($private(v)))' "$p"
    # Retain one empty suffix argument for the Expected formatter.
    sed -i 's/"NonZeroU64", "", stringify!/"NonZeroU64", SUFFIX, stringify!/' "$p"
    cat >>"$p" <<'RS'
    const SUFFIX: &str = "";
    nonzero_qty!(px, PxPriv, Px);
    use std::{io, ptr::drop_in_place, hint::black_box};
RS
        cat >>"$p" <<'RS'
    impl Px {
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
pub fn keep_px_io() {
    std::hint::black_box([qty::px::negative::<serde_json::Error> as *const (), qty::px::zero::<serde_json::Error> as *const ()]);
    std::hint::black_box([qty::Px::one::<u8> as *const (), qty::Px::two::<u8> as *const ()]);
}
RS
    sed -n '/^mod qty {$/,$p' "$p" | sed 's/\bqty\b/other/g; s/\bPx\b/OtherPx/g; s/keep_px_io/keep_other_io/g' > "$out/$k.rs"
    cat "$out/$k.rs" >>"$p"
    RUSTFLAGS="-Csymbol-mangling-version=v0 --remap-path-prefix=$PWD/src/global-constants/vendor/serde_json-1.0.152=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc \
        -j2 --manifest-path "$d/Cargo.toml" --offline --locked --release --quiet \
        --target-dir "$out/$k" -- -Ccodegen-units=16 -Csave-temps -Clinker=true
done
