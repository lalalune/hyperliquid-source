#![crate_type = "lib"]
use std::fmt::{self, Debug};

pub struct User([u8; 20]);

impl Debug for User {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "User({})", address::Address(address::Bytes(self.0)))
    }
}

#[unsafe(no_mangle)]
pub fn key<'a>(p: &'a &&User) -> &'a dyn Debug {
    p
}
