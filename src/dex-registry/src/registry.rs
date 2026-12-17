//! Checked Perp DEX index (`Pdi`) lookup, registry storage, and cross-DEX queries.
//!
//! Anchored to node #115:
//! - `l1/src/dex_registry/perp_dex.rs:29,34` (`0x4201750`, `0x42017d0` — `Vec<PerpDex>` bounds check, stride `0x200`)
//! - `l1/src/dex_registry/clearinghouses.rs:11,17` (`0x2753a70` — `Vec<Clearinghouse>` bounds check, stride `0x510`)
//! - `l1/src/dex_registry/dex_registry.rs:37` (`0x2c774c0` — zipped `(perp_dexes, clearinghouses)` scan)

use crate::{
    disabled_state_codec::DisabledState,
    schema::{DexKind, DexMetadata, Hip3Schema},
    sub_deployers::Hip3DeployAction,
    Address,
};

/// Native struct stride observed in `0x420175e` (`shlq $0x9, %rbx` = 512 bytes) for `PerpDex`.
pub const OBSERVED_PERP_DEX_STRIDE: usize = 0x200;

/// Native struct stride observed in `0x2c775a3` (`addq $0x510, %r15` = 1,296 bytes) for `Clearinghouse`.
pub const OBSERVED_CLEARINGHOUSE_STRIDE: usize = 0x510;

/// Perp DEX Index (`0` = Main DEX, `1..` = registered HIP-3 DEXes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pdi(pub usize);

impl Pdi {
    pub const MAIN: Self = Self(0);

    pub const fn is_main(self) -> bool {
        self.0 == 0
    }
}

/// Errors returned by checked DEX registry lookups and registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// Out-of-range PDI (matches `cmpq 0x10(%rdi), %rsi; jae` in `0x4201755` / `0x42017d5`).
    UnknownPdi { pdi: Pdi, len: usize },
    /// Duplicate HIP-3 DEX short name on registration.
    DuplicateDexName(String),
    /// Main DEX already registered at PDI 0, or attempted to register HIP-3 before Main.
    InvalidMainDexOrder,
    /// Caller lacks deployer or sub-deployer authority for the action.
    UnauthorizedDeployer,
    /// DEX is disabled by the user, validators or quote-token migration.
    DexDisabled(DisabledState),
    /// Raw 16 rejects Main before examining the disabled byte (0x156).
    MainDexMigration,
    /// Quote-token migration requires a user-disabled DEX.
    DexNotDisabled,
    /// The quote token has already been migrated.
    DexAlreadyMigrated,
}

/// One registered perpetual DEX pairing its metadata with its clearinghouse state `C`.
#[derive(Clone, Debug)]
pub struct PerpDexSlot<C> {
    pub pdi: Pdi,
    pub metadata: DexMetadata,
    pub clearinghouse: C,
}

/// Registry holding the Main DEX (`Pdi(0)`) and all HIP-3 DEXes (`Pdi(1..)`),
/// mirroring the parallel `Vec<PerpDex>` + `Vec<Clearinghouse>` layout observed
/// at `0x4201750` and `0x2c774c0`.
#[derive(Clone, Debug)]
pub struct DexRegistry<C> {
    slots: Vec<PerpDexSlot<C>>,
}

impl<C> Default for DexRegistry<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C> DexRegistry<C> {
    pub fn new() -> Self {
        Self { slots: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Registers the Main DEX at `Pdi(0)`. Must be registered first.
    pub fn register_main(
        &mut self,
        metadata: DexMetadata,
        clearinghouse: C,
    ) -> Result<Pdi, RegistryError> {
        if !self.slots.is_empty() || metadata.kind() != DexKind::Main {
            return Err(RegistryError::InvalidMainDexOrder);
        }
        let pdi = Pdi::MAIN;
        self.slots.push(PerpDexSlot {
            pdi,
            metadata,
            clearinghouse,
        });
        Ok(pdi)
    }

    /// Registers a HIP-3 DEX at the next sequential `Pdi`.
    pub fn register_hip3(
        &mut self,
        metadata: DexMetadata,
        clearinghouse: C,
    ) -> Result<Pdi, RegistryError> {
        if self.slots.is_empty() {
            return Err(RegistryError::InvalidMainDexOrder);
        }
        let name = match &metadata {
            DexMetadata::Hip3 { schema, .. } => &schema.name,
            DexMetadata::Main { .. } => return Err(RegistryError::InvalidMainDexOrder),
        };
        // The empty name is the Main DEX's wire name (`pdi_by_name("")`
        // resolves to `Pdi::MAIN`), so a HIP-3 DEX registered under it
        // would be silently shadowed by Main on every name lookup.
        if name.is_empty() || self.pdi_by_name(name).is_some() {
            return Err(RegistryError::DuplicateDexName(name.clone()));
        }
        let pdi = Pdi(self.slots.len());
        self.slots.push(PerpDexSlot {
            pdi,
            metadata,
            clearinghouse,
        });
        Ok(pdi)
    }

    /// Checked lookup by `Pdi` (`perp_dex.rs:29` / `clearinghouses.rs:11`).
    pub fn get(&self, pdi: Pdi) -> Result<&PerpDexSlot<C>, RegistryError> {
        self.slots.get(pdi.0).ok_or(RegistryError::UnknownPdi {
            pdi,
            len: self.slots.len(),
        })
    }

    /// Checked mutable lookup by `Pdi` (`perp_dex.rs:34` / `clearinghouses.rs:17`).
    pub fn get_mut(&mut self, pdi: Pdi) -> Result<&mut PerpDexSlot<C>, RegistryError> {
        let len = self.slots.len();
        self.slots
            .get_mut(pdi.0)
            .ok_or(RegistryError::UnknownPdi { pdi, len })
    }

    /// Lookup a HIP-3 DEX index by its short wire name (`schema.name`).
    pub fn pdi_by_name(&self, name: &str) -> Option<Pdi> {
        if name.is_empty() {
            return (!self.slots.is_empty()).then_some(Pdi::MAIN);
        }
        // 0x446af70 and 0x446b070 scan live rows. get_mut can change
        // the name or variant, so a registration-time index can go stale.
        self.slots
            .iter()
            .position(|slot| {
                matches!(&slot.metadata, DexMetadata::Hip3 { schema, .. } if schema.name == name)
            })
            .map(Pdi)
    }

    fn require_enabled(disabled: DisabledState) -> Result<(), RegistryError> {
        match disabled {
            DisabledState::Na => Ok(()),
            state => Err(RegistryError::DexDisabled(state)),
        }
    }

    /// Checks the caller's permission and the HIP-3 DEX state.
    /// Assumes successful payload checks and row lookup. Migration has
    /// its own admission table at 0x60a7f0. Ordinary selectors reached with
    /// AL=1 reject a disabled HIP-3 row before testing permissions.
    pub fn authorize_hip3_action(
        &self,
        pdi: Pdi,
        action: Hip3DeployAction,
        caller: &Address,
    ) -> Result<&Hip3Schema, RegistryError> {
        let slot = self.get(pdi)?;
        let migration = action == Hip3DeployAction::MigrateDexQuoteToken;
        match &slot.metadata {
            DexMetadata::Main { .. } if migration => Err(RegistryError::MainDexMigration),
            DexMetadata::Main { .. } => Err(RegistryError::UnauthorizedDeployer),
            DexMetadata::Hip3 { schema, state, .. } => {
                // Raw tags 2..=10, 12..=15 and 17 reach 0x2c48356
                // with AL=1. Batch helpers set result+0x28 on success.
                let state_first = action.is_hip3_star()
                    || matches!(
                        action,
                        Hip3DeployAction::SetOracle
                            | Hip3DeployAction::HaltTrading
                            | Hip3DeployAction::InsertMarginTable
                            | Hip3DeployAction::SetFeeRecipient
                            | Hip3DeployAction::SetMarginTableIds
                            | Hip3DeployAction::SetOpenInterestCaps
                            | Hip3DeployAction::SetFundingMultipliers
                            | Hip3DeployAction::SetMarginModes
                            | Hip3DeployAction::SetDeployerFees
                            | Hip3DeployAction::SetFundingInterestRates
                            | Hip3DeployAction::SetFundingClamps
                            | Hip3DeployAction::DisableDex
                            | Hip3DeployAction::SetPerpAnnotation
                    );
                if migration {
                    // Only state 1 jumps straight to the owner check (0x2c481aa).
                    match state.disabled_state {
                        DisabledState::Na => return Err(RegistryError::DexNotDisabled),
                        DisabledState::UserDisabled => {}
                        DisabledState::ValidatorDisabled => {
                            return Err(RegistryError::DexDisabled(state.disabled_state))
                        }
                        DisabledState::M => return Err(RegistryError::DexAlreadyMigrated),
                    }
                } else if state_first {
                    Self::require_enabled(state.disabled_state)?;
                }
                if !schema
                    .sub_deployers
                    .is_authorized(&schema.deployer, action, caller)
                {
                    return Err(RegistryError::UnauthorizedDeployer);
                }
                if !state_first && !migration {
                    Self::require_enabled(state.disabled_state)?;
                }
                Ok(schema)
            }
        }
    }

    /// For a non-override request to set `UserDisabled`, apply the registry
    /// checks for `disableDex` and the 0-to-1 write at 0x2c4b080. The exchange
    /// checks the halted markets separately. See RE-010-node115-dex-disable-precedence.
    ///
    /// Other requested states and the override flag are separate registry
    /// operations outside the recovered `disableDex` arm.
    pub fn set_disabled_state(
        &mut self,
        pdi: Pdi,
        caller: &Address,
        new_state: DisabledState,
        is_validator_override: bool,
    ) -> Result<DisabledState, RegistryError> {
        let slot = self.get_mut(pdi)?;
        match &mut slot.metadata {
            DexMetadata::Main { .. } => Err(RegistryError::UnauthorizedDeployer),
            DexMetadata::Hip3 { schema, state, .. } => {
                if !is_validator_override && new_state == DisabledState::UserDisabled {
                    Self::require_enabled(state.disabled_state)?;
                }
                if !is_validator_override
                    && !schema.sub_deployers.is_authorized(
                        &schema.deployer,
                        Hip3DeployAction::DisableDex,
                        caller,
                    )
                {
                    return Err(RegistryError::UnauthorizedDeployer);
                }
                // The validator-disabled state is the validators' to set
                // and to lift: a deployer/sub-deployer transition may
                // neither enter it (forging a validator disable) nor
                // leave it (undoing one by re-enabling or downgrading
                // to UserDisabled).
                if !is_validator_override
                    && (new_state == DisabledState::ValidatorDisabled
                        || state.disabled_state == DisabledState::ValidatorDisabled)
                {
                    return Err(RegistryError::UnauthorizedDeployer);
                }
                let prev = state.disabled_state;
                state.disabled_state = new_state;
                Ok(prev)
            }
        }
    }

    /// Scans across all registered DEX slots in PDI order (mirroring `0x2c774c0`
    /// `dex_registry.rs:37`), returning `true` as soon as `predicate` matches.
    pub fn any_slot<F>(&self, predicate: F) -> bool
    where
        F: FnMut(&PerpDexSlot<C>) -> bool,
    {
        self.slots.iter().any(predicate)
    }

    pub fn iter(&self) -> impl Iterator<Item = &PerpDexSlot<C>> {
        self.slots.iter()
    }
}
