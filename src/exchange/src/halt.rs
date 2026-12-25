//! Node #115 perpDeploy.haltTrading in the shared dispatcher at 0x2c47660.
//! See RE-010-node115-exchange-halt for the caller and continuation boundary.

use crate::{
    clock::ExchangeTime,
    orchestrator::Exchange,
    stake_requirement::{Chain, StakeInputs, TAG_OK},
    Address,
};
use action_wire::user::nested::perp::HaltTrading;
use dex_registry::{
    disabled_state_codec::DisabledState,
    registry::{Pdi, RegistryError},
    schema::DexMetadata,
    sub_deployers::Hip3DeployAction,
};
use node115_assets::{MetaError, PerpAsset, PerpNameLookupError};
use std::time::Duration;

pub const TAG_COIN_TOO_LONG: u16 = 0x158;
pub const TAG_UNKNOWN_DEX: u16 = 0x156;
pub const TAG_UNKNOWN_COIN: u16 = 0x68;
pub const TAG_RECENT_SETTLEMENT: u16 = 0x7d;
pub const TAG_DEX_DISABLED: u16 = 0x178;
pub const TAG_UNAUTHORIZED: u16 = 0xf4;
pub const HALT_REQUIRED: &str = "all assets must be halted before disabling dex";

/// Rust distinguishes the three successful set transitions. They all
/// return 0x1a2 to the native dispatcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HaltOutcome {
    Halted,
    Resumed,
    Unchanged,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PerpDeployError {
    Rejected(u16),
    UnknownCoin(String),
    Message(&'static str),
    /// Checked Rust projections of native panic paths.
    Registry(RegistryError),
    Metadata(MetaError),
    IndexOverflow,
}

pub use PerpDeployError as HaltError;

impl PerpDeployError {
    pub fn tag(&self) -> Option<u16> {
        match self {
            Self::Rejected(tag) => Some(*tag),
            Self::Message(_) => Some(0xf0),
            Self::UnknownCoin(_) => Some(TAG_UNKNOWN_COIN),
            _ => None,
        }
    }
}

impl Exchange {
    /// Resolver at 0x2c4faf0. Only DEX selection uses the prefix. The
    /// second lookup compares the complete, case-sensitive wire name.
    pub fn resolve_perp_coin(&self, coin: &str) -> Result<PerpAsset, HaltError> {
        self.resolve_perp_market(coin).map(|(_, asset)| asset)
    }

    pub(crate) fn resolve_perp_market(&self, coin: &str) -> Result<(Pdi, PerpAsset), HaltError> {
        if coin.len() > 100 {
            return Err(HaltError::Rejected(TAG_COIN_TOO_LONG));
        }
        let name = coin.split_once(':').map_or("", |(name, _)| name);
        let pdi = if name.is_empty() {
            Pdi::MAIN
        } else {
            self.dex_registry
                .pdi_by_name(name)
                .ok_or(HaltError::Rejected(TAG_UNKNOWN_DEX))?
        };
        let slot = self.dex_registry.get(pdi).map_err(HaltError::Registry)?;
        slot.clearinghouse
            .perp_meta
            .asset_by_name(coin)
            .map(|asset| (pdi, asset))
            .map_err(|error| match error {
                PerpNameLookupError::UnknownName(name) => HaltError::UnknownCoin(name),
                PerpNameLookupError::IndexOverflow => HaltError::IndexOverflow,
            })
    }

    /// Both single-coin arms (3 and 15) enter the same check at 0x2c4834f.
    pub(crate) fn admit_perp_market(
        &self,
        coin: &str,
        caller: Address,
        permission: Hip3DeployAction,
    ) -> Result<Address, PerpDeployError> {
        let (pdi, _) = self.resolve_perp_market(coin)?;
        self.admit_perp_dex(pdi, caller, permission)
    }

    fn admit_perp_dex(
        &self,
        pdi: Pdi,
        caller: Address,
        permission: Hip3DeployAction,
    ) -> Result<Address, PerpDeployError> {
        let slot = self
            .dex_registry
            .get(pdi)
            .map_err(PerpDeployError::Registry)?;
        let DexMetadata::Hip3 { schema, state, .. } = &slot.metadata else {
            return Err(PerpDeployError::Rejected(TAG_UNAUTHORIZED));
        };
        if state.disabled_state != DisabledState::Na {
            return Err(PerpDeployError::Rejected(TAG_DEX_DISABLED));
        }
        if !schema
            .sub_deployers
            .is_authorized(&schema.deployer, permission, &caller)
        {
            return Err(PerpDeployError::Rejected(TAG_UNAUTHORIZED));
        }
        Ok(schema.deployer)
    }

    /// Arm 14 of 0x2c47660 takes the short DEX name directly. A second
    /// disable fails at the early check, even for the schema deployer.
    /// See RE-010-node115-exchange-disable for the stake counter join.
    pub fn disable_dex(&mut self, name: &str, caller: Address) -> Result<(), PerpDeployError> {
        if name.len() > 100 {
            return Err(PerpDeployError::Rejected(TAG_COIN_TOO_LONG));
        }
        let pdi = self
            .dex_registry
            .pdi_by_name(name)
            .ok_or(PerpDeployError::Rejected(TAG_UNKNOWN_DEX))?;
        self.admit_perp_dex(pdi, caller, Hip3DeployAction::DisableDex)?;

        // No user callback or other mutation between the two name lookups.
        let slot = self
            .dex_registry
            .get_mut(pdi)
            .map_err(PerpDeployError::Registry)?;
        let meta = &slot.clearinghouse.perp_meta;
        for local in 0..meta.universe.len() {
            let key = meta
                .pdi
                .perp_checked(local as u64)
                .ok_or(PerpDeployError::IndexOverflow)?;
            if !slot.clearinghouse.halted_perps.contains(&key) {
                return Err(PerpDeployError::Message(HALT_REQUIRED));
            }
        }
        // Only the enabled HIP-3 arm of the late table is reachable here.
        let DexMetadata::Hip3 { state, .. } = &mut slot.metadata else {
            return Err(PerpDeployError::Rejected(TAG_UNKNOWN_DEX));
        };
        state.disabled_state = DisabledState::UserDisabled;
        Ok(())
    }

    /// Arm 3 of 0x2c47660. The caller supplies the identity from the
    /// outer perpDeploy wrapper. This arm checks the DEX state before
    /// checking deployer or sub-deployer permission (selector 12).
    /// The stake check always uses the schema deployer. See
    /// [`Self::halt_trading_after_admission`] for the two settlement passes.
    pub fn halt_trading<T>(
        &mut self,
        action: &HaltTrading<'_>,
        caller: Address,
        inputs: &StakeInputs<'_>,
        collect: impl FnOnce(&mut Self, PerpAsset) -> T,
        process: impl FnOnce(&mut Self, PerpAsset, T),
    ) -> Result<HaltOutcome, HaltError> {
        let deployer =
            self.admit_perp_market(action.coin, caller, Hip3DeployAction::HaltTrading)?;
        // Arm 3 checks one coin against its own row at 0x2c485e7.
        // Both lookups precede any registry mutation.
        self.halt_trading_after_admission(action, deployer, inputs, collect, process)
    }

    /// The caller supplies the admitted address at RSP+0x2bc (schema
    /// deployer on the 0x2c48732 path). This does not authorize a signer.
    /// Only a fresh insertion performs the market cleanup and collects
    /// settlement records (0x2bee86d through 0x4473440). The caller supplies
    /// these operations and the subsequent processing at 0x276d4d0. The
    /// updated HIP-3 clock is visible to the second operation.
    pub fn halt_trading_after_admission<T>(
        &mut self,
        action: &HaltTrading<'_>,
        stake_address: Address,
        inputs: &StakeInputs<'_>,
        collect: impl FnOnce(&mut Self, PerpAsset) -> T,
        process: impl FnOnce(&mut Self, PerpAsset, T),
    ) -> Result<HaltOutcome, HaltError> {
        let asset = self.resolve_perp_coin(action.coin)?;
        if !action.is_halted {
            let tag = self
                .check_hip3_stake(stake_address, inputs)
                .map_err(HaltError::Metadata)?;
            if tag != TAG_OK {
                return Err(HaltError::Rejected(tag));
            }
        }

        // Both helpers select the row again by global index / 10,000.
        let pdi = Pdi(asset.pdi().0 as usize);
        let slot = self
            .dex_registry
            .get_mut(pdi)
            .map_err(HaltError::Registry)?;
        if let DexMetadata::Hip3 { state, .. } = &slot.metadata {
            if action.is_halted {
                let seconds = match inputs.chain {
                    Chain::Sandbox | Chain::Testnet => 300,
                    Chain::Local | Chain::Mainnet => 3600,
                };
                let last = ExchangeTime::from(state.last_settlement_time);
                if inputs.now < last.deadline(Duration::from_secs(seconds)) {
                    return Err(HaltError::Rejected(TAG_RECENT_SETTLEMENT));
                }
            } else if state.disabled_state != DisabledState::Na {
                return Err(HaltError::Rejected(TAG_DEX_DISABLED));
            }
        }

        if action.is_halted {
            return self.halt_market(asset, inputs.now, collect, process);
        }
        Ok(if slot.clearinghouse.halted_perps.remove(&asset) {
            HaltOutcome::Resumed
        } else {
            HaltOutcome::Unchanged
        })
    }

    /// 0x2bee760: halt one market without a stake, clock or DEX state check.
    /// The perpDeploy arm and the decided validator votes (0x2913750) share it.
    /// Only a fresh insertion runs `collect` (cleanup and 0x4473440) and
    /// `process` (0x276d4d0).
    pub fn halt_market<T>(
        &mut self,
        asset: PerpAsset,
        now: ExchangeTime,
        collect: impl FnOnce(&mut Self, PerpAsset) -> T,
        process: impl FnOnce(&mut Self, PerpAsset, T),
    ) -> Result<HaltOutcome, HaltError> {
        let pdi = Pdi(asset.pdi().0 as usize);
        let slot = self
            .dex_registry
            .get_mut(pdi)
            .map_err(HaltError::Registry)?;
        if !slot.clearinghouse.halted_perps.insert(asset) {
            return Ok(HaltOutcome::Unchanged);
        }
        let records = collect(self, asset);
        // 0x4473b06..0x4473b35 runs even for an empty account walk.
        let slot = self
            .dex_registry
            .get_mut(pdi)
            .map_err(HaltError::Registry)?;
        if let DexMetadata::Hip3 { state, .. } = &mut slot.metadata {
            state.last_settlement_time = now.into();
        }
        process(self, asset, records);
        Ok(HaltOutcome::Halted)
    }
}
