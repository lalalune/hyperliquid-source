// MIT. RE-002 #11388
use std::sync::Arc;
pub struct Entry {
    pub prefix: Vec<u8>,
    pub store: Arc<up::PersistentShardKvStore>,
    pub kind: u8,
}
#[derive(Clone)]
pub struct Bundle(pub Entry, pub Entry, pub Entry);
#[no_mangle]
pub fn duplicate(source: &Bundle) -> Bundle {
    source.clone()
}
impl Clone for Entry {
    #[inline]
    fn clone(&self) -> Self {
        // SAFETY: Vec<u8> allocations cannot exceed isize::MAX bytes.
        unsafe { std::hint::assert_unchecked(self.prefix.len() <= isize::MAX as usize) };
        Self {
            prefix: self.prefix.clone(),
            store: self.store.clone(),
            kind: self.kind,
        }
    }
}
