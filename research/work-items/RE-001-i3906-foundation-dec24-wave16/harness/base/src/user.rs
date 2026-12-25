//! Key and value of the per-user map. Only the sizes, the offsets and the default value are known.
use chrono::NaiveDateTime;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

/// The node hashes the 20 bytes without a length prefix.
impl std::hash::Hash for User {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Four {
    pub a: u64,
    pub b: u64,
    pub c: u64,
    pub d: u64,
}

/// 64 bytes; the order count is at +0x20.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub head: Four,
    pub open: u64,
    pub other: u64,
    pub since: NaiveDateTime,
    pub flag: bool,
    pub mode: Option<bool>,
    pub last: u8,
}
