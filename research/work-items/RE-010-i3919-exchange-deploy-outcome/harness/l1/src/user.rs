/// A 20-byte account address.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct User(pub [u8; 20]);

impl User {
    pub const ZERO: User = User([0; 20]);

    pub fn is_zero(&self) -> bool { *self == User::ZERO }

    /// No deployer is stored for the zero address.
    pub fn non_zero(self) -> Option<User> { if self.is_zero() { None } else { Some(self) } }
}

pub static NOBODY: User = User([0; 20]);
#[inline]
pub fn nobody() -> &'static [u8; 20] { &NOBODY.0 }

