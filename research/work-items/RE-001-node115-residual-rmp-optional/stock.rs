use serde::{
    ser::{SerializeStruct, Serializer},
    Serialize,
};
use std::{hint::black_box, num::NonZeroU64};
type Value = Option<NonZeroU64>;
#[inline(never)]
fn put<S: SerializeStruct>(s: &mut S, key: &'static str, value: &Value) -> Result<(), S::Error> {
    s.serialize_field(key, value)
}
struct State([Value; 2]);
impl Serialize for State {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = &self.0;
        let mut record = s.serialize_struct("State", 2)?;
        if v[0].is_some() {
            put(&mut record, "M", &v[0])?
        }
        if v[1].is_some() {
            put(&mut record, "m", &v[1])?
        }
        record.end()
    }
}
fn main() {
    black_box(rmp_serde::to_vec::<State> as fn(_) -> _);
}
