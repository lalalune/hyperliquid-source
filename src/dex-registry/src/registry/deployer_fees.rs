//! Raw 13 of the #115 deploy dispatcher `0x2c47660`: the fee scale and growth
//! mode that a deployer sets per asset (RE-007-i3920-set-deployer-fees).

use super::{asset::AssetMetadata, CoinListError, DexRegistry, RegistryError};
use crate::{
    disabled_record::Timestamp,
    metadata_reader::{read_fee_states, DeployerFeeState, GrowthMode, Stamp},
    reload::{fee_payload, timestamp},
    schema::DexMetadata,
    sub_deployers::Hip3DeployAction,
    Address,
};

/// Longest scale text (0x36cb1cd).
pub const FEE_SCALE_MAX_LEN: usize = 100;
/// Largest scale without growth mode (0x459608); allowed.
pub const FEE_SCALE_MAX: f64 = 3.0;
/// End of the scales with growth mode (0x4593e8); not allowed.
pub const GROWTH_FEE_SCALE_END: f64 = 10.0;

/// One entry of the action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeployerFeeChange<'a> {
    pub coin: &'a str,
    pub scale: &'a str,
    pub growth_mode: bool,
}

/// Seconds between two changes of one asset (0x4564b0, chosen at 0x2c42724).
pub const fn fee_change_interval_secs(mainnet: bool) -> u64 {
    if mainnet {
        2_592_000
    } else {
        60
    }
}

/// Whether a stored state is one that `0x36cb1b0` or the mode writer
/// `0x448d090`, which lowers the scale to 3 for the two other modes, can leave.
pub fn fee_scale_allowed(scale: f64, mode: GrowthMode) -> bool {
    match mode {
        GrowthMode::Enabled => (0.0..GROWTH_FEE_SCALE_END).contains(&scale),
        GrowthMode::Disabled | GrowthMode::Blocked => (0.0..=FEE_SCALE_MAX).contains(&scale),
    }
}

/// Rejections of [`DexRegistry::set_deployer_fees`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeployerFeeError {
    Coins(CoinListError),
    /// Main, a disabled row or a caller without the permission.
    Registry(RegistryError),
    /// 0x158 at 0x36cb2a7.
    ScaleTooLong,
    /// Status of the number reader: 0xb0 or 0xaf.
    BadNumber(u16),
    /// Scale outside 0..=3 without growth mode (0xf5 at 0x36cb3c3).
    ScaleOutOfRange,
    /// Scale outside 0..10 with growth mode (0xf6 at 0x36cb3b2).
    GrowthScaleOutOfRange,
    /// The DEX has a Star state (0x1a1 at 0x2c43230).
    StarDex,
    /// Growth mode asked for while this or another asset of the DEX is
    /// blocked from it (0xf7 at 0x2c4323b and 0x2c42df7).
    GrowthModeBlocked,
    /// The last change of the asset is too recent (0xf0 at 0x2c43292).
    TooSoon,
    /// The stored fee states of the row do not decode. No action makes this.
    InvalidState,
}

impl DeployerFeeError {
    pub const fn tag(&self) -> Option<u16> {
        Some(match self {
            Self::Coins(error) => error.tag(),
            Self::Registry(_) | Self::InvalidState => return None,
            Self::ScaleTooLong => 0x158,
            Self::BadNumber(tag) => *tag,
            Self::ScaleOutOfRange => 0xf5,
            Self::GrowthScaleOutOfRange => 0xf6,
            Self::StarDex => 0x1a1,
            Self::GrowthModeBlocked => 0xf7,
            Self::TooSoon => 0xf0,
        })
    }

    /// Owned message of the 0xf0 rejection. It says 30 days on every chain:
    /// 0x434a84 takes its number from 0x458cd8, not from the interval in use.
    pub const fn message(&self) -> Option<&'static str> {
        match self {
            Self::TooSoon => Some("can only change fee once every 30 days"),
            _ => None,
        }
    }
}

const UNSET: DeployerFeeState = DeployerFeeState {
    fs: 1.0,
    gm: GrowthMode::Disabled,
    lct: None,
};

/// `0x448c930`. A state equal to the default is not kept.
fn store(states: &mut Vec<(u64, DeployerFeeState)>, asset: u64, new: DeployerFeeState) {
    let at = states.iter().position(|(key, _)| *key == asset);
    let at = at.unwrap_or_else(|| {
        states.push((asset, UNSET));
        states.len() - 1
    });
    let state = &mut states[at].1;
    if (state.fs, state.gm) != (new.fs, new.gm) {
        *state = new;
    }
    if *state == UNSET {
        states.swap_remove(at);
    }
}

/// The fee states of a row, in the order of its map.
pub fn deployer_fees(metadata: &DexMetadata) -> Option<Vec<(u64, DeployerFeeState)>> {
    match metadata {
        DexMetadata::Hip3 { df: Some(raw), .. } => read_fee_states(raw),
        _ => Some(Vec::new()),
    }
}

impl<C> DexRegistry<C> {
    /// Raw 13 of the dispatcher from its entry. `changes` holds each coin
    /// once, in byte order. The coins select the DEX (`0x2c66d00`) and the
    /// caller is authorized before any scale is read. `0x2c425d0` then takes
    /// the entries in order and writes only after the last one has passed.
    ///
    /// `number` is `0x43099f0` followed by `0x5c44b40`. `too_soon` tells for
    /// the last change of an asset whether that time plus
    /// [`fee_change_interval_secs`] is still after the block time `now`.
    pub fn set_deployer_fees(
        &mut self,
        caller: &Address,
        changes: &[DeployerFeeChange<'_>],
        now: Timestamp,
        too_soon: impl Fn(Timestamp) -> bool,
        number: impl Fn(&str) -> Result<f64, u16>,
        assets: impl Fn(&mut C) -> &mut AssetMetadata,
    ) -> Result<(), DeployerFeeError> {
        use DeployerFeeError as E;
        let coins = changes.iter().map(|change| change.coin);
        let (pdi, found) = self.coins_of_one_dex(coins, assets).map_err(E::Coins)?;
        self.authorize_hip3_action(pdi, Hip3DeployAction::SetDeployerFees, caller)
            .map_err(E::Registry)?;
        let mut states = deployer_fees(&self.slots[pdi.0].metadata).ok_or(E::InvalidState)?;
        let star = matches!(&self.slots[pdi.0].metadata, DexMetadata::Hip3 { ss: Some(_), .. });
        let any_blocked = states.iter().any(|(_, s)| s.gm == GrowthMode::Blocked);
        let (year, ordinal) = now.date.year_ordinal();
        let (secs, nanos) = now.time.seconds_nanos();
        let now = Stamp { year, ordinal, secs, nanos };
        let mut passed = Vec::with_capacity(changes.len());
        for (index, change) in found.into_iter().zip(changes) {
            if change.scale.len() > FEE_SCALE_MAX_LEN {
                return Err(E::ScaleTooLong);
            }
            let fs = number(change.scale).map_err(E::BadNumber)?;
            let mut gm = if change.growth_mode {
                GrowthMode::Enabled
            } else {
                GrowthMode::Disabled
            };
            if !fee_scale_allowed(fs, gm) {
                return Err(if change.growth_mode {
                    E::GrowthScaleOutOfRange
                } else {
                    E::ScaleOutOfRange
                });
            }
            if star {
                return Err(E::StarDex);
            }
            let asset = (pdi.0 * 10_000 + index) as u64;
            let old = states.iter().find(|(key, _)| *key == asset);
            let old = old.map_or(UNSET, |&(_, state)| state);
            if old.gm == GrowthMode::Blocked {
                if change.growth_mode {
                    return Err(E::GrowthModeBlocked);
                }
                // 0x2c42a84: the deployer cannot take the block away.
                gm = GrowthMode::Blocked;
            }
            if (old.fs, old.gm) != (fs, gm) {
                let last = old.lct.map(timestamp).transpose();
                if last.map_err(|_| E::InvalidState)?.is_some_and(&too_soon) {
                    return Err(E::TooSoon);
                }
            }
            if change.growth_mode && any_blocked {
                return Err(E::GrowthModeBlocked);
            }
            passed.push((asset, DeployerFeeState { fs, gm, lct: Some(now) }));
        }
        for (asset, state) in passed {
            store(&mut states, asset, state);
        }
        let payload = fee_payload(states).map_err(|_| E::InvalidState)?;
        if let DexMetadata::Hip3 { df, .. } = &mut self.slots[pdi.0].metadata {
            *df = payload;
        }
        Ok(())
    }
}
