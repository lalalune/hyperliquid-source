//! The open orders of a state file as one value: the books of the first
//! perpetual DEX (Exchange field 1), the spot books (field 2) and the open
//! order tracker of the first clearinghouse (Locus `cls`). The three keys are
//! those of this repository. The values have the spelling of the #115 writer.

use super::clearing::OpenOrderTracker;
use super::exchange::{Keys, named_record};
use super::spot::Books;
use super::super::state_guards::GuardError;
use super::super::state_records::{Value, refuse_byte};
use super::super::state_scalars::Cursor;
use super::wire::{self, Encode, Writer};

named_record!(OpenOrders {
    perp: Books = "perp",
    spot: Books = "spot",
    tracker: OpenOrderTracker = "tracker",
});

impl OpenOrders {
    /// `None` if a map has a key twice.
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        self.encode(&mut Writer(&mut out)).ok()?;
        Some(out)
    }

    /// Only the spelling of [`Self::to_bytes`] is read.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut c = Cursor { bytes, at: 0 };
        let orders = Self::read(&mut c, None).ok()?;
        (c.at == bytes.len() && orders.to_bytes()? == bytes).then_some(orders)
    }
}
