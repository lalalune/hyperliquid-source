use std::hash::{Hash, Hasher};
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
impl Hash for H160 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

#[inline(never)]
pub fn put(m: &mut indexmap::IndexMap<H160, String>, k: H160, s: String) {
    m.insert(k, s);
}
