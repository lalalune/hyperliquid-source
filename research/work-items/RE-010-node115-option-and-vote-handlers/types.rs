//! Error layout and the two-form map shared by both roots. Offsets and sizes are read from the code;
//! names are chosen here.
use std::collections::{BTreeMap, VecDeque};

pub type User = [u8; 20];
pub type Check = Result<(), Error>;

/// 112 bytes. The owned variants keep the drop glue a call, as it is in the node (0x2c94f00, 842 bytes).
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Texts(Vec<String>) = 1,
    Table(BTreeMap<u64, String>) = 2,
    Boxed(Box<String>, String) = 3,
    Nested(Vec<Vec<String>>, String) = 4,
    Lists(BTreeMap<String, Vec<u64>>) = 5,
    Pairs(Vec<Box<String>>, BTreeMap<u32, u8>) = 6,
    Unknown(User) = 7,
    Queue(VecDeque<String>) = 8,
    Call(Box<dyn Fn()>) = 9,
    Owner = 0x11,
    Tagged(Vec<(u8, String)>) = 20,
    Wide(Vec<(u16, u16, String, String)>) = 21,
    Short(BTreeMap<u16, Vec<String>>) = 22,
    Deep(Vec<Vec<Vec<String>>>) = 23,
    Trees(BTreeMap<u8, BTreeMap<u8, String>>) = 24,
    Counted(VecDeque<(String, u64)>) = 25,
    Three(String, String, String) = 26,
    Maybe(Vec<Option<Box<u64>>>) = 27,
    Both(BTreeMap<u32, (String, String)>) = 28,
    Forest(Vec<BTreeMap<u8, String>>) = 29,
    Rows(VecDeque<Vec<String>>) = 30,
    Mixed(Vec<String>, Vec<u8>, String) = 31,
    Last = 0x1a1,
}

/// Sorted ring for few entries, tree for many.
#[derive(Clone)]
pub enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
impl<K: Ord, V> Map<K, V> {
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Self::Ring(r) => {
                r.binary_search_by(|(at, _)| at.cmp(key)).ok().and_then(|i| r.get_mut(i)).map(|(_, v)| v)
            }
            Self::Tree(t) => t.get_mut(key),
        }
    }
}

/// The recording router passes a state with one field that is 0xb70 bytes longer.
pub const LONGER: usize = if cfg!(recording) { 0xb70 } else { 0 };
