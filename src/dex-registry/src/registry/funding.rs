//! Raw 8, 9 and 10 of the #115 deploy dispatcher `0x2c47660`: the funding
//! values that a deployer sets per asset (RE-007-i3920-set-funding-values).

use super::{asset::AssetMetadata, CoinListError, DexRegistry, RegistryError};
use crate::{sub_deployers::Hip3DeployAction, Address};

/// Longest value text (0x2c4374d).
pub const FUNDING_TEXT_MAX_LEN: usize = 100;

/// The selector that the three bodies pass to `0x2c43530` in EDX.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum FundingSetting {
    /// Raw 8.
    Multiplier = 0,
    /// Raw 9.
    InterestRate = 1,
    /// Raw 10.
    Clamp = 2,
}

impl FundingSetting {
    pub const ALL: [Self; 3] = [Self::Multiplier, Self::InterestRate, Self::Clamp];

    /// Bounds at 0x60f970 and 0x60f958. Both ends are allowed.
    pub fn allows(self, value: f64) -> bool {
        let (min, max) = match self {
            Self::Multiplier => (0.0, 10.0),
            Self::InterestRate => (-0.01, 0.01),
            Self::Clamp => (0.0, 0.01),
        };
        (min..=max).contains(&value)
    }

    fn action(self) -> Hip3DeployAction {
        match self {
            Self::Multiplier => Hip3DeployAction::SetFundingMultipliers,
            Self::InterestRate => Hip3DeployAction::SetFundingInterestRates,
            Self::Clamp => Hip3DeployAction::SetFundingClamps,
        }
    }
}

/// The three maps at +0x60, +0xa8 and +0xf0 of a 0x200-byte per-DEX record
/// (exchange +0x3ac0). They keep the order of the first insertion, and a new
/// value for a known asset stays at its place.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FundingValues([Vec<(u64, f64)>; 3]);

impl FundingValues {
    pub fn entries(&self, setting: FundingSetting) -> &[(u64, f64)] {
        &self.0[setting as usize]
    }

    /// `0x2b6d730`.
    pub fn insert(&mut self, setting: FundingSetting, asset: u64, value: f64) {
        let map = &mut self.0[setting as usize];
        match map.iter_mut().find(|(key, _)| *key == asset) {
            Some((_, old)) => *old = value,
            None => map.push((asset, value)),
        }
    }
}

/// Rejections of [`DexRegistry::set_funding_values`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FundingValueError {
    Coins(CoinListError),
    /// Main, a disabled row or a caller without the permission.
    Registry(RegistryError),
    /// Text longer than 100 bytes (0x158 at 0x2c438ea).
    TextTooLong,
    /// Status of the reader: 0xb0 for a bad text (`0x43099f0`), 0xaf for a
    /// decimal without an f64 (0x2c437b4).
    BadNumber(u16),
    /// Outside the bounds of the setting (0xf0 at 0x2c43a86).
    OutOfRange(FundingSetting),
}

impl FundingValueError {
    /// Owned message of the 0xf0 rejection (0x431a81 and the names at 0x60e2b4).
    pub fn message(&self) -> Option<&'static str> {
        match self {
            Self::OutOfRange(FundingSetting::Multiplier) => Some("Invalid funding multiplier"),
            Self::OutOfRange(FundingSetting::InterestRate) => Some("Invalid funding interest rate"),
            Self::OutOfRange(FundingSetting::Clamp) => Some("Invalid funding clamp"),
            _ => None,
        }
    }
}

impl<C> DexRegistry<C> {
    /// Raw 8, 9 and 10 of the dispatcher from its entry. `values` holds each
    /// coin once, in byte order. The coins select the DEX (`0x2c66730`) and
    /// the caller is authorized before any text is read. `0x2c43530` then
    /// takes the entries in order: text length, number, bounds. It writes the
    /// map only after the last entry has passed.
    ///
    /// `number` is `0x43099f0` followed by `0x5c44b40`.
    pub fn set_funding_values(
        &mut self,
        caller: &Address,
        setting: FundingSetting,
        values: &[(&str, &str)],
        number: impl Fn(&str) -> Result<f64, u16>,
        assets: impl Fn(&mut C) -> &mut AssetMetadata,
        funding: impl Fn(&mut C) -> &mut FundingValues,
    ) -> Result<(), FundingValueError> {
        use FundingValueError as E;
        let coins = values.iter().map(|&(coin, _)| coin);
        let (pdi, found) = self.coins_of_one_dex(coins, assets).map_err(E::Coins)?;
        self.authorize_hip3_action(pdi, setting.action(), caller)
            .map_err(E::Registry)?;
        let mut pairs = Vec::with_capacity(values.len());
        for (index, &(_, text)) in found.into_iter().zip(values) {
            if text.len() > FUNDING_TEXT_MAX_LEN {
                return Err(E::TextTooLong);
            }
            let value = number(text).map_err(E::BadNumber)?;
            if !setting.allows(value) {
                return Err(E::OutOfRange(setting));
            }
            pairs.push(((pdi.0 * 10_000 + index) as u64, value));
        }
        let maps = funding(&mut self.slots[pdi.0].clearinghouse);
        for (asset, value) in pairs {
            maps.insert(setting, asset, value);
        }
        Ok(())
    }
}
