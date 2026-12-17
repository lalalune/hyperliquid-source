use std::collections::BTreeSet;
use primitive_types::H160;
use serde::Serialize;

pub fn to_owned_named<T: Serialize>(v: &T) -> Vec<u8> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    v.serialize(&mut s).unwrap();
    s.into_inner()
}

#[derive(Serialize)]
pub struct Owned { pub child_addresses: BTreeSet<H160>, pub other: BTreeSet<H160> }

pub fn ser_owned(o: &Owned) -> Vec<u8> { to_owned_named(o) }
pub fn ser_set(o: &BTreeSet<H160>) -> Vec<u8> { to_owned_named(o) }
