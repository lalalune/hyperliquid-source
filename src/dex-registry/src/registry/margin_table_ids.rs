//! Raw 6 of the #115 deploy dispatcher `0x2c47660`: the margin table IDs that
//! a deployer sets on its assets (RE-007-i3920-set-margin-table-ids).

use super::{tables::IndexedMetadata, CoinListError, DexRegistry, RegistryError};
use crate::{sub_deployers::Hip3DeployAction, Address};

/// IDs below this are built in and are not looked up (0x2c44352).
const FIRST_CUSTOM_ID: u32 = 50;

/// Rejections of [`DexRegistry::set_margin_table_ids`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MarginTableIdError {
    Coins(CoinListError),
    /// Main, a disabled row or a caller without the permission.
    Registry(RegistryError),
    /// The DEX has no table with an ID of 50 or more (0x16a at 0x2c44713).
    /// Holds the ID of the entry before it, as the status does. For the first
    /// entry the status holds a leftover of the register r13d.
    UnknownTable(Option<u32>),
    /// The target panics (margin_table.rs:145:105, called at 0x4477dae):
    /// built-in table 0 has no tiers, and the comparison of an empty with a
    /// filled table unwraps `None`.
    EmptyTable,
}

impl<C> DexRegistry<C> {
    /// Raw 6 (`setMarginTableIds`) of the dispatcher from its entry. `ids`
    /// holds each coin once, in byte order. The coins select the DEX
    /// (`0x2c66a20`) and the caller is authorized (selector 13) before any ID
    /// is looked up. `0x2c440c0` tests all IDs, then `0x2c43ef0` writes them
    /// with `0x4477d00`.
    ///
    /// Custom tables count as filled. The writer also updates the users with
    /// a position on the DEX; that is not modelled here.
    pub fn set_margin_table_ids<T: 'static>(
        &mut self,
        caller: &Address,
        ids: &[(&str, u32)],
        metadata: impl Fn(&mut C) -> &mut IndexedMetadata<T>,
    ) -> Result<(), MarginTableIdError> {
        use MarginTableIdError as E;
        let coins = ids.iter().map(|&(coin, _)| coin);
        let (pdi, found) = self
            .coins_of_one_dex(coins, |row| &mut metadata(row).assets)
            .map_err(E::Coins)?;
        self.authorize_hip3_action(pdi, Hip3DeployAction::SetMarginTableIds, caller)
            .map_err(E::Registry)?;
        let IndexedMetadata { assets, tables } = metadata(&mut self.slots[pdi.0].clearinghouse);
        let mut previous = None;
        for &(_, id) in ids {
            if id >= FIRST_CUSTOM_ID && !tables.contains(id) {
                return Err(E::UnknownTable(previous));
            }
            previous = Some(id);
        }
        let records = &mut assets.records;
        for (&index, &(_, id)) in found.iter().zip(ids) {
            if (records[index].key == 0) != (id == 0) {
                return Err(E::EmptyTable);
            }
        }
        for (index, &(_, id)) in found.into_iter().zip(ids) {
            records[index].key = id;
        }
        Ok(())
    }
}
