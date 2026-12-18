// MIT. Address and nonce layout witness.
#[cfg_attr(derived, derive(PartialEq))]
#[derive(Clone, Copy, PartialOrd, Ord, Eq)]
pub struct Key {
    pub user: [u8; 20],
    pub nonce: u64,
}
#[cfg(not(derived))]
impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.user == other.user && self.nonce == other.nonce
    }
}
