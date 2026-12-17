//! Decision wrapper of the two finalization vote tables.
//!
//! `0x3f0e920` (`0x3f0e920..0x3f0eb08`) serves owner +0x128 with the epoch as
//! key and no value. `0x3f0eb10` (`0x3f0eb10..0x3f0ed7a`) serves owner +0xb8
//! with a withdrawal key and the voted hash.
//! Evidence: `research/work-items/RE-011-node115-bridge-identity-batch-18/`.

/// A vote table whose `record` step does the counting.
pub trait VoteTable {
    type Key: Copy;
    type Value;
    type Voter;
    type History;
    /// Signer maps removed with a decided entry. The first has 32-byte rows.
    type First;
    type Second;

    /// `0x368b9d0` and `0x368c5b0`. Returns the removed entry on a decision.
    fn record(
        &mut self,
        key: &Self::Key,
        value: &Self::Value,
        voter: &Self::Voter,
        history: &Self::History,
        count: u64,
    ) -> Option<(Self::First, Self::Second, Self::Value)>;
}

/// Reports the decided key and value. The maps are released with the entry,
/// after the result is formed.
#[inline]
pub fn vote<T: VoteTable>(
    table: &mut T,
    key: &T::Key,
    value: &T::Value,
    voter: &T::Voter,
    history: &T::History,
    count: u64,
) -> Option<(T::Key, T::Value)> {
    table
        .record(key, value, voter, history, count)
        .map(|entry| (*key, entry.2))
}
