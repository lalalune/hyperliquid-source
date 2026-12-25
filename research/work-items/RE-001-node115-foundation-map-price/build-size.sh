#!/usr/bin/env bash
# Start from build.sh's completed price probe, using a new output root.
set -euo pipefail
dir=$2
[[ "$dir" =~ ^work/[a-zA-Z0-9_-]+$ ]] && [[ ! -e "$dir" ]] || exit 2
mkdir "$dir"
cp -r "$1/probe" "$dir/"
d=$dir/probe
q=research/work-items/RE-004-node115-priv-qty-visitors/harness/l/src/lib.rs
cat >>"$d/small_map/src/lib.rs" <<'RS'
pub struct Field<T>(pub std::marker::PhantomData<T>);
impl<'a,T:serde::Deserialize<'a>> serde::de::DeserializeSeed<'a> for Field<T> {
    type Value = T;
    #[inline]
    fn deserialize<D:serde::Deserializer<'a>>(self,d:D) -> Result<T,D::Error> {
        T::deserialize(d)
    }
}
RS
{
 echo "pub mod sizes { use small_map::Field;"
 sed -n '3,5p;40,72p' "$q" | sed 's/"i64", "",/"i64", SUFFIX,/;s/fn visit_seq</#[inline(always)] fn visit_seq</;s/a.next_element::<i64>()/a.next_element_seed(Field::<i64>(std::marker::PhantomData))/;s/a.next_element::<de::IgnoredAny>()/a.next_element_seed(Field::<de::IgnoredAny>(std::marker::PhantomData))/'
 cat <<'RS'
const SUFFIX: &str = ""; signed_qty!(szi, SziPriv, Szi);
#[inline(never)]
pub fn retain<E: de::Error>() {
    std::hint::black_box(std::ptr::drop_in_place::<E> as unsafe fn(_));
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
    std::hint::black_box(E::invalid_length as *const ());
    std::hint::black_box(E::custom::<std::fmt::Arguments<'static>> as *const ());
}

}
RS
} >>"$d/pairs/src/lib.rs"
sed -i '$d' "$d/models.rs"
echo '    m_54: Market, sizes::Szi;
    m_55: Market, i64;
}' >>"$d/models.rs"
cat >>"$d/src/main.rs" <<'RS'
#[no_mangle]
pub fn sizes_read() {
    black_box(sizes::retain::<Error> as *const ());
    black_box(<sizes::Szi as Deserialize>::deserialize::<&mut Reader> as *const ());
    black_box(<i64 as Deserialize>::deserialize::<&mut Reader> as *const ());
    black_box(<serde::de::IgnoredAny as Deserialize>::deserialize::<&mut Reader> as *const ());
    black_box(<Vec<(i64,serde::de::IgnoredAny)> as Deserialize>::deserialize::<&mut Reader> as *const ());
}
RS
sed -i 's/sdallocx(p, l.size(), 0)/sdallocx(p, l.size(), if l.align() <= 16 \&\& l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 })/' "$d/src/main.rs"
case ${3:-size} in
  size) sed -i '/::one::<u8>/d' "$d/src/main.rs" ;;
  extra-io) ;;
  *) exit 2 ;;
esac
RUSTFLAGS="-Csymbol-mangling-version=v0 --remap-path-prefix=$PWD/src/global-constants/vendor/serde_json-1.0.152=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc -j3 --manifest-path "$d/Cargo.toml" --offline --locked --release --quiet --target-dir "$dir/second" --features drop_by_reference -- -Ccodegen-units=16 -Csave-temps -Clinker=true
