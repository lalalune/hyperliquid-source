//! A hand-written visitor in its own module. #115 has such visitors, and they call
//! `any_inner::<IgnoredAny>` from another codegen unit. Without one, LLVM sees every caller of
//! that helper and removes its constant `allow_bytes` argument from all of them.
use serde::de::{Deserialize, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::fmt;

pub struct Tail<T>(pub T, pub usize);
struct V<T>(std::marker::PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
    type Value = Tail<T>;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a value with ignored trailing fields")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Tail<T>, A::Error> {
        let first = a.next_element()?.ok_or_else(|| A::Error::invalid_length(0, &self))?;
        let mut n = 0;
        while a.next_element::<IgnoredAny>()?.is_some() {
            n += 1;
        }
        Ok(Tail(first, n))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Tail<T>, A::Error> {
        let mut first = None;
        let mut n = 0;
        while a.next_key::<IgnoredAny>()?.is_some() {
            if first.is_none() {
                first = Some(a.next_value()?);
            } else {
                a.next_value::<IgnoredAny>()?;
                n += 1;
            }
        }
        Ok(Tail(first.ok_or_else(|| A::Error::custom("empty map"))?, n))
    }
}
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Tail<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_tuple(2, V(std::marker::PhantomData))
    }
}
