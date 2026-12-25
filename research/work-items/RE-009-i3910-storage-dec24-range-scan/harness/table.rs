//! One table of the block store and its range scan, rebuilt from node #115 0x2698000.
//! Names are inferred. `cfg(neg_*)` selects the source controls of verify.py.
mod rocksdb;
use std::cmp::Ordering;
use std::marker::PhantomData;
use std::ptr::NonNull;
use std::sync::Arc;

/// Stand-in for the store error: tags 0 and 1 own nothing, 2 is one pointer dropped through the first
/// slot of its vtable (as `anyhow::Error`), 3 and 4 own a string.
#[repr(u64)]
pub enum Error {
    BadKey,
    Missing,
    Any(Thin),
    Text(String),
    Decode(String),
}
pub struct Thin(NonNull<Head>);
#[repr(C)]
pub struct Head {
    vtable: &'static VTable,
}
pub struct VTable {
    drop: unsafe fn(NonNull<Head>),
}
impl Drop for Thin {
    fn drop(&mut self) {
        unsafe { (self.0.as_ref().vtable.drop)(self.0) }
    }
}

/// One part of a row key.
pub trait Part: Copy {
    fn bytes(&self) -> Vec<u8>;
    /// The part in the bytes after the row prefix; `None` if there are no bytes.
    fn suffix(rest: &[u8]) -> Result<Option<Self>, Error>;
}
impl Part for () {
    #[inline]
    fn bytes(&self) -> Vec<u8> {
        Vec::new()
    }
    fn suffix(rest: &[u8]) -> Result<Option<Self>, Error> {
        if rest.is_empty() { Ok(None) } else { Err(Error::BadKey) }
    }
}
impl Part for u64 {
    #[inline]
    fn bytes(&self) -> Vec<u8> {
        self.to_be_bytes().to_vec()
    }
    #[cfg(not(neg_direct_key))]
    fn suffix(rest: &[u8]) -> Result<Option<Self>, Error> {
        let mut bytes = [0u8; 8];
        let count = match rest.len() {
            0 => 0usize,
            8 => {
                bytes.copy_from_slice(rest);
                1
            }
            _ => return Err(Error::BadKey),
        };
        Ok((0..count).map(|_| u64::from_be_bytes(bytes)).last())
    }
    #[cfg(neg_direct_key)]
    fn suffix(rest: &[u8]) -> Result<Option<Self>, Error> {
        if rest.is_empty() {
            return Ok(None);
        }
        let bytes = rest.try_into().map_err(|_| Error::BadKey)?;
        Ok(Some(u64::from_be_bytes(bytes)))
    }
}

pub trait Value: Sized {
    fn decode(bytes: &[u8]) -> Result<Self, Error>;
}

#[repr(C)]
pub struct Table<K, L> {
    prefix: Vec<u8>,
    db: Arc<rocksdb::DB>,
    _keys: PhantomData<(K, L)>,
}

/// Inclusive bounds; at most `limit` rows, from `end` down if `reverse`.
pub struct Scan<L> {
    pub limit: Option<usize>,
    pub start: L,
    pub end: L,
    pub reverse: bool,
}

impl<K: Part, L: Part + Ord> Table<K, L> {
    pub fn row_prefix(&self, k: K) -> Vec<u8> {
        let parts: &[Vec<u8>] = &[self.prefix.clone(), k.bytes()];
        parts.concat()
    }

    pub fn row_key(&self, k: K, l: L) -> Vec<u8> {
        let parts: &[Vec<u8>] = &[self.row_prefix(k), l.bytes()];
        parts.concat()
    }

    #[cfg(not(neg_no_key_helper))]
    fn key(rest: &[u8]) -> Option<L> {
        L::suffix(rest).ok().flatten()
    }

    fn value<V: Value>(bytes: &[u8]) -> Option<V> {
        #[cfg(neg_value_ok)]
        return V::decode(bytes).ok();
        #[cfg(not(neg_value_ok))]
        V::decode(bytes).into_iter().next()
    }

    pub fn scan<V: Value>(&self, k: K, scan: &Scan<L>) -> Vec<V> {
        #[cfg(neg_late_bounds)]
        let empty = scan.start > scan.end || scan.limit == Some(0);
        let Scan { limit, start, end, reverse } = *scan;
        #[cfg(not(neg_late_bounds))]
        let empty = start > end || limit == Some(0);
        let rows = if empty {
            Vec::new()
        } else {
            let mut rows = Vec::new();
            let low = self.row_key(k, start);
            let high = self.row_key(k, end);
            let prefix = self.row_prefix(k);
            let mut it = self.db.raw_iterator();
            let (far, stop) = if reverse {
                it.seek_for_prev(high);
                (low, Ordering::Less)
            } else {
                it.seek(low);
                (high, Ordering::Greater)
            };
            while it.valid() {
                let Some(key) = it.key() else { break };
                let Some(rest) = key.strip_prefix(prefix.as_slice()) else { break };
                if key.cmp(far.as_slice()) == stop {
                    break;
                }
                let Some(value) = it.value() else { break };
                #[cfg(neg_no_key_helper)]
                let key = L::suffix(rest).ok().flatten();
                #[cfg(not(neg_no_key_helper))]
                let key = Self::key(rest);
                if let Some(l) = key {
                    if let Some(v) = Self::value::<V>(value) {
                        rows.push((l, v));
                        #[cfg(not(neg_limit))]
                        let full = limit.is_some_and(|n| rows.len() >= n);
                        #[cfg(neg_limit)]
                        let full = limit.is_some_and(|n| rows.len() > n);
                        if full {
                            break;
                        }
                    }
                }
                if reverse { it.prev() } else { it.next() }
            }
            rows
        };
        rows.into_iter().map(|(_, v)| v).collect()
    }
}
