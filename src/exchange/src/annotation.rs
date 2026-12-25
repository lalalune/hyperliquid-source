//! HIP-3 setPerpAnnotation, node #115 dispatcher 0x2c47660, arm 15.
//! See RE-010-node115-exchange-annotation for validation and replacement.

use crate::{clock::ExchangeTime, halt::PerpDeployError, orchestrator::Exchange, Address};
use action_wire::user::nested::perp::PerpAnnotation;
use dex_registry::{registry::Pdi, sub_deployers::Hip3DeployAction};
use std::{collections::BTreeMap, time::Duration};

pub const DAILY_LIMIT: &str = "can only change perp annotation once per day";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Annotation {
    pub category: String,
    pub description: String,
    pub display_name: Option<String>,
    pub keywords: Vec<String>,
    pub updated_at: ExchangeTime,
}

impl Annotation {
    /// 0x3be2390: the field lengths in this order, all with status 0x158,
    /// then the owned copy with the clock. The keyword collector 0x3d3ae00
    /// admits a ten-byte word in either position.
    pub fn new(action: &PerpAnnotation<'_>, now: ExchangeTime) -> Result<Self, u16> {
        if action.category.len() > 15
            || action.description.len() > 400
            || action.display_name.is_some_and(|name| name.len() > 9)
            || action.keywords.len() > 2
            || action.keywords.iter().any(|word| word.len() > 10)
        {
            return Err(0x158);
        }
        Ok(Self {
            category: action.category.to_owned(),
            description: action.description.to_owned(),
            display_name: action.display_name.map(str::to_owned),
            keywords: action
                .keywords
                .iter()
                .map(|word| (*word).to_owned())
                .collect(),
            updated_at: now,
        })
    }
}

/// 0x2c4b700..0x2c4b80d: a new asset is free, another one must wait.
pub fn replace<K: Ord>(
    annotations: &mut BTreeMap<K, Annotation>,
    asset: K,
    new: Annotation,
) -> Result<(), &'static str> {
    if let Some(previous) = annotations.get(&asset) {
        // The duration at 0x459ac0 is added to the stored three-word
        // timestamp. Equality is permitted, even on calendar fallback.
        if new.updated_at < previous.updated_at.deadline(Duration::from_secs(86_400)) {
            return Err(DAILY_LIMIT);
        }
    }
    annotations.insert(asset, new);
    Ok(())
}

impl Exchange {
    /// The wrapper supplies the effective caller. Name and permission
    /// checks precede the byte limits. Only valid data reaches the clock.
    pub fn set_perp_annotation(
        &mut self,
        action: &PerpAnnotation<'_>,
        caller: Address,
        now: ExchangeTime,
    ) -> Result<(), PerpDeployError> {
        self.admit_perp_market(action.coin, caller, Hip3DeployAction::SetPerpAnnotation)?;
        let asset = self.resolve_perp_coin(action.coin)?;
        let new = Annotation::new(action, now).map_err(PerpDeployError::Rejected)?;
        let annotations = &mut self
            .dex_registry
            .get_mut(Pdi(asset.pdi().0 as usize))
            .map_err(PerpDeployError::Registry)?
            .clearinghouse
            .annotations;
        replace(annotations, asset, new).map_err(PerpDeployError::Message)
    }
}
