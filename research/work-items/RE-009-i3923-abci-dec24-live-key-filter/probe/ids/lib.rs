//! 20-byte account keys. Two types with one layout, one for each twin; see the README.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct UserA(pub [u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct UserB(pub [u8; 20]);

/// Instantiate the vector growth upstream: #115 reaches it through the GOT.
pub fn push_a(v: &mut Vec<UserA>, u: UserA) {
    v.push(u)
}

pub fn push_b(v: &mut Vec<UserB>, u: UserB) {
    v.push(u)
}
