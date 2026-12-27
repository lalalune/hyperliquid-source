//! MIT. Layout of `IndexMap<u64, usize>` and its lookup. The hash search is a stand-in.
use crate::others::index_of;
#[repr(C)]
pub struct Bucket {
    pub hash: u64,
    pub key: u64,
    pub value: usize,
}
#[repr(C)]
pub struct Slots {
    pub entries: Vec<Bucket>,
    pub table: [u64; 4],
}
impl Slots {
    #[inline]
    pub fn get(&self, key: &u64) -> Option<&usize> {
        if let Some(i) = index_of(self, *key) {
            let row = &self.entries[i];
            Some(&row.value)
        } else {
            None
        }
    }
}
