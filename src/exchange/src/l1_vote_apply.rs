//! Node #115 `ValidatorL1VoteAction` once its vote decides: the apply step
//! 0x2913750 (timed copy 0x50d3f40, recording copy 0x50d3530) for D, Q, C, P,
//! G and E (0x2c51ab0). O (0x2c59960) is
//! `action_dispatch::outcome::State::apply_vote`. Evidence:
//! research/work-items/RE-010-node115-l1-vote-apply.
use crate::{
    aqav2::{NONZERO_TOKEN, UNKNOWN_TOKEN},
    clock::ExchangeTime,
    halt::{HaltError, TAG_COIN_TOO_LONG, TAG_UNKNOWN_DEX},
    orchestrator::Exchange,
    Address,
};
use action_dispatch::l1_vote::{token_name_valid, VoteKey, TOKEN_NAME_ERROR};
use action_wire::user::{nested::global::GlobalVote, Aqav2Role};
use dex_registry::{
    registry::{Pdi, RegistryError},
    schema::DexMetadata,
};
use node115_assets::{PerpAsset, Token};
use std::collections::BTreeMap;

/// D: the asset is not in the row of its own id; the id is at reply +8 (0x46aac00).
pub const TAG_UNKNOWN_ASSET: u16 = 0x64;
/// D: the wire id saturated to u32::MAX, which 0x46aac00 reads as a spot pair.
pub const TAG_UNKNOWN_SPOT: u16 = 0x195;
/// G: the DEX has the fixed schedule (row +0x408).
pub const TAG_FIXED_SCHEDULE: u16 = 0x1a1;
/// G: the row of the asset id is the main DEX (0x448d090).
pub const TAG_MAIN_DEX: u16 = 0xf3;
/// E: the stakers are the same user, or one of them has no fitting role or is
/// a staker of another token.
pub const TAG_STAKER: u16 = 0x166;
/// E: token 0 has no EVM contract.
pub const TAG_NO_EVM_CONTRACT: u16 = 0x167;
/// E: the rebalance contract is the EVM contract of token 0, or differs from
/// the one of the existing row.
pub const TAG_REBALANCE_CONTRACT: u16 = 0x168;
/// E: the treasury EVM address has code or an exchange user row, or differs
/// from the one of the existing row.
pub const TAG_TREASURY_EVM: u16 = 0x169;
/// Last asset whose wire id is `asset + 100_000` (0x2913fad).
const LAST_WIRE_ASSET: u64 = 0x5f4_5a5f;
/// 0x459608: upper bound of a scale whose mode changes to a non-zero one.
const MAX_CHANGED_SCALE: f64 = 3.0;

/// One entry (0x30 bytes) of the settings map at DEX row +0x3c0.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FeeScale {
    pub value: f64,
    pub mode: u8,
    /// +0x10; cleared whenever the mode changes.
    pub time: Option<ExchangeTime>,
}

impl Default for FeeScale {
    /// The setting of an asset that has no entry.
    fn default() -> Self {
        Self {
            value: 1.0,
            mode: 1,
            time: None,
        }
    }
}

/// One row of the token map `ta2` (exchange +0x398, value 0xa0 bytes). The
/// vote never touches the daily records `wo`, `ts` and `h` of an existing row
/// and starts a new one with empty records, so they are not projected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aqav2Token {
    /// `tes` at value +0x48.
    pub technical_staker: Address,
    /// `trs` at +0x5c.
    pub treasury_staker: Address,
    /// `tea` at +0x70.
    pub treasury_evm_address: Address,
    /// `erc` at +0x84.
    pub evm_rebalance_contract: Address,
    /// +0x98; false in a new row.
    pub ie: bool,
}

/// What E reads outside [`Exchange`].
pub struct Aqav2Inputs<'a> {
    /// Token count at +0xb8.
    pub token_count: u64,
    /// EVM contract of token 0 (row +0x12c).
    pub first_contract: Option<Address>,
    /// 0x2c59480 without an additional requirement, see
    /// [`Exchange::check_stake_requirement`]. An error is the reply.
    pub stake: &'a dyn Fn(&Exchange, Address) -> Result<(), L1VoteError>,
    /// The EVM account's code hash is neither absent nor the empty one
    /// (0x434d930). Its nonce and balance are not read.
    pub has_code: &'a dyn Fn(Address) -> bool,
    /// The address has a row in the user map at +0x968.
    pub is_user: &'a dyn Fn(Address) -> bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum L1VoteError {
    Rejected(u16),
    /// Status word and the qword at reply +8.
    RejectedWith(u16, u64),
    /// 0x68 with the complete wire name.
    UnknownCoin(String),
    /// Projection of a native panic path.
    Halt(HaltError),
    /// O, or E without its inputs.
    Unsupported,
}

impl From<HaltError> for L1VoteError {
    fn from(error: HaltError) -> Self {
        match error {
            HaltError::Rejected(tag) => Self::Rejected(tag),
            HaltError::UnknownCoin(name) => Self::UnknownCoin(name),
            other => Self::Halt(other),
        }
    }
}

impl From<RegistryError> for L1VoteError {
    fn from(error: RegistryError) -> Self {
        Self::Halt(HaltError::Registry(error))
    }
}

fn row(asset: PerpAsset) -> Pdi {
    Pdi(asset.pdi().0 as usize)
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("the vote text is a String in node #115")
}

impl Exchange {
    /// 0x2913750(out, vote, state). `halt` is the market halt 0x2bee760, see
    /// [`Exchange::halt_market`]; it is called after the state writes of the
    /// arm. An error leaves the state unchanged.
    pub fn apply_l1_vote(
        &mut self,
        vote: &VoteKey,
        aqav2: Option<&Aqav2Inputs<'_>>,
        mut halt: impl FnMut(&mut Self, PerpAsset) -> Result<(), HaltError>,
    ) -> Result<(), L1VoteError> {
        match vote {
            // One coin. The resolved asset goes through its wire id and the
            // global vote `I`, which looks it up again in the row of the id.
            VoteKey::D(coin) => {
                let asset = self.resolve_perp_coin(text(coin))?;
                if asset.0 > LAST_WIRE_ASSET {
                    return Err(L1VoteError::Rejected(TAG_UNKNOWN_SPOT));
                }
                let listed = self.dex_registry.get(row(asset)).is_ok_and(|slot| {
                    asset.split().1 < slot.clearinghouse.perp_meta.universe.len() as u64
                });
                if !listed {
                    return Err(L1VoteError::RejectedWith(TAG_UNKNOWN_ASSET, asset.0));
                }
                Ok(halt(self, asset)?)
            }
            // Also through a global vote (`A`, 0x243cc80 / 0x243f0e0).
            &VoteKey::Q(user, present) => self
                .apply_global(0, &GlobalVote::A((user, present)), |_| &[])
                .map_err(|_| L1VoteError::Unsupported),
            VoteKey::C(name, deployer) => {
                if !token_name_valid(name) {
                    return Err(L1VoteError::Rejected(TOKEN_NAME_ERROR));
                }
                self.canonical_deployers
                    .insert(text(name).to_owned(), *deployer);
                Ok(())
            }
            VoteKey::P(name, disabled) => {
                // The ids are complete before the first halt (0x22b3160).
                let mut assets = Vec::new();
                self.dex_registry
                    .apply_validator_disabled(
                        text(name),
                        *disabled,
                        |dex| dex.perp_meta.universe.len() as u64,
                        |_, asset| assets.push(PerpAsset(asset)),
                    )
                    .map_err(|error| match error {
                        RegistryError::DexNameTooLong => L1VoteError::Rejected(TAG_COIN_TOO_LONG),
                        RegistryError::DexRegistrationMismatch => {
                            L1VoteError::Rejected(TAG_UNKNOWN_DEX)
                        }
                        other => other.into(),
                    })?;
                for asset in assets {
                    halt(self, asset)?;
                }
                Ok(())
            }
            VoteKey::G(coin, reset) => self.apply_fee_mode(text(coin), *reset),
            &VoteKey::E {
                token,
                technical_staker,
                treasury_staker,
                treasury_evm_address,
                evm_rebalance_contract,
            } => self.apply_aqav2_token(
                token,
                Aqav2Token {
                    technical_staker,
                    treasury_staker,
                    treasury_evm_address,
                    evm_rebalance_contract,
                    ie: false,
                },
                aqav2.ok_or(L1VoteError::Unsupported)?,
            ),
            VoteKey::O(_) => Err(L1VoteError::Unsupported),
        }
    }

    /// E: 0x2913a4d, then 0x2c51ab0. Only token 0 can have a row this way.
    fn apply_aqav2_token(
        &mut self,
        token: u64,
        row: Aqav2Token,
        inputs: &Aqav2Inputs<'_>,
    ) -> Result<(), L1VoteError> {
        let reject = |tag| Err(L1VoteError::Rejected(tag));
        if token >= inputs.token_count {
            return Err(L1VoteError::RejectedWith(UNKNOWN_TOKEN, token));
        }
        if token != 0 {
            return reject(NONZERO_TOKEN);
        }
        if row.technical_staker == row.treasury_staker {
            return reject(TAG_STAKER);
        }
        self.admit_aqav2_staker(row.technical_staker, Aqav2Role::Technical, inputs)?;
        self.admit_aqav2_staker(row.treasury_staker, Aqav2Role::Treasury, inputs)?;
        match inputs.first_contract {
            None => return reject(TAG_NO_EVM_CONTRACT),
            Some(contract) if contract == row.evm_rebalance_contract => {
                return reject(TAG_REBALANCE_CONTRACT)
            }
            Some(_) => {}
        }
        if (inputs.has_code)(row.treasury_evm_address)
            || (inputs.is_user)(row.treasury_evm_address)
        {
            return reject(TAG_TREASURY_EVM);
        }
        match self.aqav2_tokens.get_mut(&token) {
            Some(held) if held.evm_rebalance_contract != row.evm_rebalance_contract => {
                reject(TAG_REBALANCE_CONTRACT)
            }
            Some(held) if held.treasury_evm_address != row.treasury_evm_address => {
                reject(TAG_TREASURY_EVM)
            }
            Some(held) => {
                held.technical_staker = row.technical_staker;
                held.treasury_staker = row.treasury_staker;
                Ok(())
            }
            None => {
                self.aqav2_tokens.insert(token, row);
                Ok(())
            }
        }
    }

    /// 0x2c57e90(out, state, staker, role): the user holds this role for token
    /// 0 (`authorizeAqav2Role`), is no staker of another token (0x22bea80
    /// collects the tokens, 0x243eea0 takes token 0 out) and has the stake.
    fn admit_aqav2_staker(
        &self,
        staker: Address,
        role: Aqav2Role,
        inputs: &Aqav2Inputs<'_>,
    ) -> Result<(), L1VoteError> {
        let authorized = self
            .aqav2_roles
            .get(&staker)
            .is_some_and(|held| held.token == Token(0) && held.role == role);
        let elsewhere = self.aqav2_tokens.iter().any(|(token, row)| {
            *token != 0 && (row.technical_staker == staker || row.treasury_staker == staker)
        });
        if !authorized || elsewhere {
            return Err(L1VoteError::Rejected(TAG_STAKER));
        }
        (inputs.stake)(self, staker)
    }

    /// G: `reset` moves mode 2 back to 1; without it every other mode goes to
    /// 2. The name selects the row for the gate and the current mode
    /// (0x449d7f0), the asset id selects the row that is written (0x446b3f0).
    fn apply_fee_mode(&mut self, coin: &str, reset: bool) -> Result<(), L1VoteError> {
        let (pdi, asset) = self.resolve_perp_market(coin)?;
        let slot = self.dex_registry.get(pdi)?;
        if matches!(slot.metadata, DexMetadata::Main { .. }) {
            return Err(L1VoteError::Rejected(TAG_UNKNOWN_DEX));
        }
        let Some(scales) = &slot.clearinghouse.fee_scales else {
            return Err(L1VoteError::Rejected(TAG_FIXED_SCHEDULE));
        };
        let current = scales.get(&asset).copied().unwrap_or_default().mode;
        if reset != (current == 2) {
            return Ok(());
        }
        let slot = self.dex_registry.get_mut(row(asset))?;
        if matches!(slot.metadata, DexMetadata::Main { .. }) {
            return Err(L1VoteError::Rejected(TAG_MAIN_DEX));
        }
        // 0x448d090 writes the map without a second look at the gate. A row
        // without a map is only possible when the stored PDI is not the index.
        let Some(scales) = &mut slot.clearinghouse.fee_scales else {
            return Err(L1VoteError::Unsupported);
        };
        set_fee_mode(scales, asset, if reset { 1 } else { 2 });
        Ok(())
    }
}

/// 0x448d090 after its main-DEX check. An entry equal to the default is not
/// kept. The native map is an IndexMap (`swap_remove`), so its iteration order
/// is not that of this key-ordered map.
pub fn set_fee_mode(
    scales: &mut BTreeMap<PerpAsset, FeeScale>,
    asset: PerpAsset,
    mode: u8,
) {
    let scale = scales.entry(asset).or_default();
    if scale.mode != mode {
        scale.mode = mode;
        scale.time = None;
        if mode != 0 {
            // `minsd value, 3.0` keeps 3.0 for an unordered value.
            scale.value = if scale.value < MAX_CHANGED_SCALE {
                scale.value
            } else {
                MAX_CHANGED_SCALE
            };
        }
    }
    if *scale == FeeScale::default() {
        scales.remove(&asset);
    }
}
