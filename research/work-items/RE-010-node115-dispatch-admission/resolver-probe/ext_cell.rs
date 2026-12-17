use std::collections::VecDeque;
pub type User = [u8; 20];
#[repr(C, align(8))]
pub struct Account {
    pub before: [u8; 0x98],
    pub cache: std::cell::Cell<u64>,
    pub target: User,
}
#[inline(never)]
pub fn locate(ring: &VecDeque<(User, Account)>, key: &User) -> Result<usize, usize> {
    ring.binary_search_by(|(k, _)| k.cmp(key))
}
