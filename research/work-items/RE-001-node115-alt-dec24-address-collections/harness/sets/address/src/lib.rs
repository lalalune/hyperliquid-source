//! The 20-byte address, in a crate that already sorts it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

pub fn sort(rows: &mut [Address]) {
    rows.sort();
}
