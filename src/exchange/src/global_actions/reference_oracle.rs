//! RE-010 #3912. TT at 0x28d0b02, setting conversion at 0x46c83b0.
use super::{checked, decimal_f64, reject, DispatchError, GlobalActionError};
use crate::{hard_policy::MAX_TEXT_LEN, orchestrator::PerpDexClearinghouse};
use action_dispatch::reference_oracle::ReferenceKey;
use action_wire::user::nested::global::{ScalarKey, Setting, TtMode, UpperTt};
use clearinghouse::oracle_compute::ConfigOverride;
use node115_assets::PerpNameLookupError;
use std::collections::BTreeMap;

const MAX_ROWS: usize = 10_000;
const EMPTY: ConfigOverride = ConfigOverride {
    word: None,
    value: None,
    byte_a: 2,
    byte_b: 2,
    mode: 3,
};

/// Changes relative to the common setting at the start of the replay.
/// Supply that initial PriceConfig to common.merge before applying an override.
#[derive(Clone, Debug, PartialEq)]
pub struct ReferenceOracleSettings {
    pub common: ConfigOverride,
    pub overrides: BTreeMap<ReferenceKey, ConfigOverride>,
}

impl Default for ReferenceOracleSettings {
    fn default() -> Self {
        Self {
            common: EMPTY,
            overrides: BTreeMap::new(),
        }
    }
}

fn convert(setting: Setting<'_>) -> Result<ConfigOverride, GlobalActionError> {
    let word = setting.n.map(checked).transpose()?;
    let value = if let Some(text) = setting.r {
        if text.len() > MAX_TEXT_LEN {
            return Err(reject(0x158));
        }
        let value = decimal_f64(text).map_err(|err| match err {
            DispatchError::Rejected(status) => reject(status),
            other => unreachable!("decimal_f64 returned {other:?}"),
        })?;
        // Keep the ordered comparisons at 0x46c84ca and 0x46c84d4.
        if value < 0.0 || value >= 1.0 {
            return Err(reject(0x155));
        }
        Some(value)
    } else {
        None
    };
    Ok(ConfigOverride {
        word,
        value,
        byte_a: setting.k.map_or(2, u8::from),
        byte_b: setting.c.map_or(2, u8::from),
        mode: match setting.m {
            Some(TtMode::E) => 0,
            Some(TtMode::A) => 1,
            Some(TtMode::D) => 2,
            None => 3,
        },
    })
}

impl PerpDexClearinghouse {
    pub(super) fn apply_reference_settings(
        &mut self,
        vote: &UpperTt<'_>,
    ) -> Result<(), GlobalActionError> {
        let common = convert(vote.d)?;
        if vote.o.len() > MAX_ROWS {
            return Err(reject(0x158));
        }
        let mut changes = BTreeMap::new();
        for &(coin, setting) in &vote.o {
            if coin.len() > MAX_TEXT_LEN {
                return Err(reject(0x158));
            }
            let asset = self
                .perp_meta
                .asset_by_name(coin)
                .map_err(|error| match error {
                    PerpNameLookupError::UnknownName(_) => reject(0x68),
                    PerpNameLookupError::IndexOverflow => GlobalActionError::Unsupported,
                })?
                .0 as usize;
            let change = convert(setting)?;
            // 0x28d4efb, 0x28d4f61 and 0x28d4fc8 use the same asset index.
            changes.insert(ReferenceKey::Spot(asset), change);
            changes.insert(ReferenceKey::Mark(asset), change);
            changes.insert(ReferenceKey::ExternalPerp(asset), change);
        }
        if vote.s.len() > MAX_ROWS {
            return Err(reject(0x158));
        }
        for &(key, setting) in &vote.s {
            let key = match key {
                ScalarKey::UsdtUsdcPx => ReferenceKey::UsdtUsdc,
                ScalarKey::NativePx => ReferenceKey::Native,
            };
            changes.insert(key, convert(setting)?);
        }

        // 0x42096d0 merges common fields but replaces each per-key record as a unit.
        let state = &mut self.prices.reference;
        if common.word.is_some() {
            state.common.word = common.word;
        }
        if common.value.is_some() {
            state.common.value = common.value;
        }
        if common.mode != EMPTY.mode {
            state.common.mode = common.mode;
        }
        if common.byte_a != EMPTY.byte_a {
            state.common.byte_a = common.byte_a;
        }
        if common.byte_b != EMPTY.byte_b {
            state.common.byte_b = common.byte_b;
        }
        for (key, change) in changes {
            if change == EMPTY {
                state.overrides.remove(&key);
            } else {
                state.overrides.insert(key, change);
            }
        }
        Ok(())
    }
}
