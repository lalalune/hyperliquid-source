// SPDX-License-Identifier: MIT
// The checkpoint reads a sequence. Its in-memory table owns another map.
#[derive(Clone)]
pub enum TierMap<K, V> {
    Flat(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

// As in RE-001-tier-clone-3921d90. The paired values are checked
// independently against the synthetic checkpoint replay.
#[derive(Clone)]
pub struct Bound(pub u64);

#[repr(C)]
pub struct StoredTier {
    pub next: Option<Bound>,
    pub deduction: Ntl,
    pub leverage: NonZeroU8,
}

impl Clone for StoredTier {
    fn clone(&self) -> Self {
        Self {
            leverage: self.leverage,
            deduction: self.deduction,
            next: self.next.as_ref().map(|bound| bound.clone()),
        }
    }
}

#[derive(Clone)]
pub struct StoredTable {
    pub description: String,
    pub tiers: TierMap<Ntl, StoredTier>,
    pub collateral_token: Token,
}

const _: () = {
    use std::mem::{offset_of, size_of};

    assert!(size_of::<MarginTableSerde>() == 56);
    assert!(size_of::<MarginTier>() == 16);
    assert!(size_of::<StoredTier>() == 32);
    assert!(offset_of!(StoredTier, deduction) == 16);
    assert!(offset_of!(StoredTier, leverage) == 24);
    assert!(size_of::<(Ntl, StoredTier)>() == 40);
    assert!(size_of::<StoredTable>() == 64);
    assert!(offset_of!(StoredTable, description) == 0);
    assert!(offset_of!(StoredTable, tiers) == 24);
    assert!(offset_of!(StoredTable, collateral_token) == 56);
    assert!(size_of::<(votes::MarginTableId, StoredTable)>() == 72);
    assert!(size_of::<PerpMeta>() == 96);
    assert!(offset_of!(PerpMeta, margin_table_id_to_margin_table) == 0x30);
};
