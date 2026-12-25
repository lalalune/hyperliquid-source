#![forbid(unsafe_code)]
use hb::{Key20, Kind5, Val48};

#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct Candidate {
    prefix: [u8; 20],
    tag: Kind5,
    suffix: [u8; 27],
}

pub fn original(cache: &hb::Cache, key: &Key20) -> Option<Val48> {
    cache.peek(key).copied()
}

pub fn candidate(cache: &lru::LruCache<Key20, Candidate>, key: &Key20) -> Option<Candidate> {
    cache.peek(key).copied()
}

pub fn borrow_original<'a>(cache: &'a hb::Cache, key: &Key20) -> Option<&'a Val48> {
    cache.peek(key)
}

pub fn borrow_candidate<'a>(
    cache: &'a lru::LruCache<Key20, Candidate>,
    key: &Key20,
) -> Option<&'a Candidate> {
    cache.peek(key)
}
