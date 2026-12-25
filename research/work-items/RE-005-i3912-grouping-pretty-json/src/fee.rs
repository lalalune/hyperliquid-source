//! The number of the variant `p`.
use serde::{Serialize, Serializer};

/// The target passes it by address to a writer of 427 bytes (0x4221260).
#[derive(Clone, Copy)]
pub struct Fee(u32);

impl Serialize for Fee {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u32(self.0)
    }
}

/// Build device: another user of `Fee`.
#[derive(Serialize)]
pub struct Fees {
    a: Fee,
    b: Fee,
}
