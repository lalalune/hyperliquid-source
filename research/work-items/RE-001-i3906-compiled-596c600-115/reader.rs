// SPDX-License-Identifier: MIT
// Static visitor experiment. Decode supplies opaque helper boundaries only.
#![allow(dead_code)]
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    str::Utf8Error,
};
include!("marker");
include!("err");
pub struct User([u8; 20]);
pub struct DateTime {
    date: std::num::NonZeroI32,
    secs: u32,
    nanos: u32,
}
pub struct Time(DateTime);
pub struct VaultOwnership {
    f: f64,
    b: u64,
}
pub struct VaultUserState {
    o: VaultOwnership,
    n: i64,
    v: Time,
    l: Time,
}
pub struct EvmUserState {
    g: u64,
    t: usize,
    b: bool,
    time: Time,
}
#[cfg(evm)]
type V = EvmUserState;
#[cfg(not(evm))]
type V = VaultUserState;
type Row = (User, V);
pub enum Store {
    Small(VecDeque<Row>),
    Large(BTreeMap<User, V>),
}
pub struct Deserializer<'a> {
    whole: &'a [u8],
    buf: &'a [u8],
    human: bool,
    marker: Option<Marker>,
    depth: u16,
}
pub struct MapAccess<'a, 'b> {
    de: &'a mut Deserializer<'b>,
    left: u32,
}
pub trait Decode {
    fn key(&self, de: &mut Deserializer, name: &str) -> Result<User, Error>;
    fn value(&self, de: &mut Deserializer, human: bool) -> Result<V, Error>;
    fn unique(&self, rows: Vec<Row>) -> Option<Store>;
    fn custom(&self, message: &str) -> Error;
}
impl MapAccess<'_, '_> {
    #[inline]
    fn next_key(&mut self, d: &dyn Decode) -> Result<Option<User>, Error> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        d.key(self.de, "User").map(Some)
    }
    #[inline]
    fn entry(&mut self, d: &dyn Decode) -> Result<Option<Row>, Error> {
        match match self.next_key(d) {
            Ok(x) => x,
            Err(e) => return Err(e),
        } {
            Some(k) => Ok(Some((
                k,
                match d.value(self.de, false) {
                    Ok(x) => x,
                    Err(e) => return Err(e),
                },
            ))),
            None => Ok(None),
        }
    }
}
#[no_mangle]
pub fn reader(map: &mut MapAccess, d: &dyn Decode) -> Result<Store, Error> {
    let n = (map.left as usize).min(1048576 / size_of::<Row>());
    let mut rows = Vec::with_capacity(n);
    while let Some(row) = map.entry(d)? {
        rows.push(row)
    }
    d.unique(rows).ok_or_else(|| d.custom("duplicate key"))
}

// Read from the object, never executed.
#[no_mangle]
pub static LAYOUT: [usize; 6] = [
    size_of::<Row>(),
    std::mem::offset_of!(Row, 1),
    size_of::<V>(),
    size_of::<Result<V, Error>>(),
    size_of::<Result<User, Error>>(),
    size_of::<Error>(),
];
