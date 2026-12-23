mod err;
pub use err::L1Error;
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Small(d) => d.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
            Self::Large(m) => m.contains_key(key),
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Address(pub [u8; 20]);

pub struct DexHead(pub [u8; 0x510]);
#[inline(never)]
pub fn balance(d: &DexHead, u: &Address) -> u64 { core::hint::black_box((d, u)); core::hint::black_box(5) }

impl Address { #[inline] pub fn system() -> Address { Address([0xfe; 20]) } }
