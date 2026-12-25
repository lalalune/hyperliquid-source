use std::hash::{Hash, Hasher};
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct Address(pub [u8; 20]);
impl Hash for Address {
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0)
    }
}
#[repr(u8)]
#[derive(Copy, Clone)]
pub enum Tag {
    A,
    B,
    C,
    D,
    E,
}
#[repr(C)]
#[derive(Copy, Clone)]
pub struct Record {
    pub count: u64,
    pub clock: [u32; 3],
    pub tag: Tag,
    pub payload: [u8; 20],
}
pub type Cache = lru::LruCache<Address, Record>;
pub fn put(cache: &mut Cache, key: Address, value: Record) -> Option<Record> {
    cache.put(key, value)
}
pub fn peek(cache: &Cache, key: &Address) -> Option<Record> {
    cache.peek(key).copied()
}
