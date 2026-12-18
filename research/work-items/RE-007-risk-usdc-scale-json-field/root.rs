// SPDX-License-Identifier: MIT
pub fn extra() {
    use json_struct_readers::*;
    use serde::Deserialize;
    use std::hint::black_box;
    black_box(Holder::deserialize::<&'static mut crate::Reader> as fn(_) -> _);
    black_box(UsdcNtlScaleSerde::deserialize::<&'static mut crate::Reader> as fn(_) -> _);

    black_box(Outer::deserialize::<&'static mut crate::Reader> as fn(_) -> _);
}
use json_struct_readers::Scale;
struct Outer(Option<Scale>);
struct Next;
#[inline(never)]
fn read_scale<'de, A: serde::de::SeqAccess<'de>>(a: &mut A) -> Result<Option<Scale>, A::Error> {
    a.next_element()
}
impl<'de> serde::de::Visitor<'de> for Next {
    type Value = Outer;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("scale sequence")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Outer, A::Error> {
        read_scale(&mut a).map(Outer)
    }
}
impl<'de> serde::Deserialize<'de> for Outer {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_seq(Next)
    }
}
