use std::sync::atomic::{AtomicU64, Ordering};
pub type Address = [u8; 20];
pub static HITS: AtomicU64 = AtomicU64::new(0);
pub struct Lookup { pub v: Vec<Address> }
#[inline(never)]
pub fn value(ex: &[u8; 0x968], tag: u8, user: &Address) -> u64 {
    HITS.fetch_add(1, Ordering::Relaxed);
    (ex[tag as usize] as u64) ^ (user[3] as u64)
}
#[inline(never)]
pub fn lookup(l: &Lookup, user: Address) -> Option<&Address> {
    HITS.fetch_add(1, Ordering::Relaxed);
    l.v.iter().find(|a| **a == user)
}
