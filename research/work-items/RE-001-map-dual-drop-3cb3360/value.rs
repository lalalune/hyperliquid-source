#[repr(C)]
pub struct Value<T> {
    prefix: [u64; 6],
    first: Vec<u64>,
    between: [u64; 2],
    second: Option<Vec<T>>,
    tail: [u64; 11],
}
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Value<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (prefix, first, between, second, tail) = Deserialize::deserialize(d)?;
        Ok(Self { prefix, first, between, second, tail })
    }
}
const _: () = {
    type V = Value<[u64; 4]>;
    type Row = (u64, V);
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Row>() == 208 && offset_of!(Row, 1) == 8);
    assert!(offset_of!(V, first) == 48 && offset_of!(V, second) == 88);
};
