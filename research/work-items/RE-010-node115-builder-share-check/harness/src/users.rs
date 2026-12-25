use std::hint::black_box;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct User(pub [u8; 20]);
/// Stand-in for the exchange state; only its address is used here.
pub struct Exchange { pub rows: u64 }
impl Exchange {
    #[inline(never)]
    pub fn knows_user(&self, user: &User) -> bool { black_box(self) as *const _ as usize != black_box(user) as *const _ as usize }
}
