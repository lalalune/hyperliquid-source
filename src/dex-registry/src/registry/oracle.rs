//! Registration effects in the clearinghouse at 0x446bf60.
use super::{
    asset::AssetMetadata,
    tables::{IndexedMetadata, MarginTables},
    CreationInputs, Pdi, RegistrationAssetStep,
};
use std::collections::{BTreeMap, BTreeSet};

/// A 32-byte lane. Only the first 28 bytes are initialized by the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct OracleLane {
    pub values: [u64; 2],
    pub stamp: [u8; 12],
}

#[derive(Default, Debug)]
pub struct Clearinghouse<M> {
    pub metadata: M,
    pub oracle: Vec<[OracleLane; 3]>,
    /// None represents the sentinel at +0x378.
    pub tracked: Option<BTreeSet<u64>>,
    /// None represents the sentinel at +0x408.
    pub overrides: Option<BTreeMap<u64, u64>>,
}

impl Clearinghouse<IndexedMetadata<()>> {
    /// Stage the asset state for a validated new HIP-3 pair at #115 0x446a6d6.
    /// The equal vector counts supply the PDI. Only table membership is
    /// projected here, so the seed at 0x3c41d08 has a unit payload.
    pub fn for_creation(input: CreationInputs<'_>) -> Self {
        Self {
            metadata: IndexedMetadata {
                assets: AssetMetadata {
                    pdi: Pdi(input.perp_count),
                    records: Vec::new(),
                },
                tables: MarginTables::Flat([(50, ())].into()),
            },
            oracle: Vec::new(),
            tracked: Some(BTreeSet::new()),
            // 0x446a550 selects the absent sentinel at +0x408 when bit 0 is clear.
            overrides: (input.flag_4d & 1 != 0).then(BTreeMap::new),
        }
    }
}

/// Checked representation of the native assertion at 0x446c1dc.
/// The metadata and key insertion may already have taken effect.
#[derive(Debug, PartialEq, Eq)]
pub enum AppendError<E> {
    Rejected(E),
    IndexMismatch { index: usize, len: usize },
}

/// Bind the external 0x447d760 check and 0x3c42130 metadata operation
/// to the oracle writes, then forward the same pair to the perp constructor.
pub struct OracleStep<C, V> {
    pub stamp: [u8; 12],
    pub check_asset: C,
    pub register_metadata: V,
}

pub(super) trait AssetCheck<M, E> {
    fn validate(
        &mut self,
        selected: &Clearinghouse<M>,
        main: &Clearinghouse<M>,
        prefix: Option<&str>,
    ) -> Result<[u64; 2], E>;
}

impl<M, E, C> AssetCheck<M, E> for C
where
    C: FnMut(&Clearinghouse<M>, &Clearinghouse<M>) -> Result<[u64; 2], E>,
{
    fn validate(
        &mut self,
        selected: &Clearinghouse<M>,
        main: &Clearinghouse<M>,
        _: Option<&str>,
    ) -> Result<[u64; 2], E> {
        self(selected, main)
    }
}

impl<M, E, C, V> RegistrationAssetStep<Clearinghouse<M>> for OracleStep<C, V>
where
    C: AssetCheck<M, E>,
    V: FnMut(&mut M) -> Result<[u64; 2], E>,
{
    type Error = AppendError<E>;

    fn check(
        &mut self,
        selected: &Clearinghouse<M>,
        main: &Clearinghouse<M>,
    ) -> Result<[u64; 2], Self::Error> {
        self.check_asset
            .validate(selected, main, None)
            .map_err(AppendError::Rejected)
    }

    fn check_slot(
        &mut self,
        slot: &super::PerpDexSlot<Clearinghouse<M>>,
        main: &Clearinghouse<M>,
    ) -> Result<[u64; 2], Self::Error> {
        let prefix = match &slot.metadata {
            super::DexMetadata::Hip3 { schema, .. } => Some(schema.name.as_str()),
            super::DexMetadata::Main { .. } => None,
        };
        self.check_asset
            .validate(&slot.clearinghouse, main, prefix)
            .map_err(AppendError::Rejected)
    }

    fn apply(
        &mut self,
        selected: &mut Clearinghouse<M>,
        checked: [u64; 2],
    ) -> Result<[u64; 2], Self::Error> {
        let [id, value] =
            (self.register_metadata)(&mut selected.metadata).map_err(AppendError::Rejected)?;
        if let Some(keys) = &mut selected.tracked {
            keys.insert(id);
        }
        let index = (id % 10_000) as usize;
        let len = selected.oracle.len();
        if index != len {
            return Err(AppendError::IndexMismatch { index, len });
        }
        let live = OracleLane {
            values: [value; 2],
            stamp: self.stamp,
        };
        let mut initial = live;
        initial.stamp = [0x1a, 0x40, 0xf6, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        selected.oracle.push([live, live, initial]);
        if checked[0] == 1 && selected.tracked.is_some() {
            if let Some(map) = &mut selected.overrides {
                map.insert(id, checked[1]);
            }
        }
        Ok([id, value])
    }
}
