//! Map from a sub-account to its owner, in a crate of its own.
#![forbid(unsafe_code)]
use node115_base::l1_map::L1Map;

#[repr(transparent)]
pub struct Owners(pub L1Map<[u8; 20], Option<[u8; 20]>>);
impl Owners {
    pub fn get(&self, user: &[u8; 20]) -> Option<&Option<[u8; 20]>> {
        self.0.get(user)
    }
    pub fn has(&self, user: [u8; 20]) -> bool {
        matches!(self.0.get(&user), Some(Some(_)))
    }
}
