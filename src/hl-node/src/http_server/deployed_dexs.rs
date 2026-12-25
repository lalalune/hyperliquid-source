//! `/info` replies about the DEXes that a signed `perpDeploy` created. Evidence:
//! `research/work-items/RE-012-i11361-deployed-dex-replies`.

use std::collections::{BTreeMap, BTreeSet};

use dex_registry::registry::PerpDexSlot;
use dex_registry::schema::{DexMetadata, Hip3Limits, Hip3Schema};
use dex_registry::sub_deployers::Hip3DeployAction as Action;
use exchange::perp_caps::OpenInterest;
use info_api::response::extended::{
    Hip3StarSubDeployerVariant as Star, PerpDexLimitsSnapshot, PerpDexSnapshot, SubDeployerVariant as Variant,
};
use info_api::response::wire_amount;

use crate::perp_deploy::{Deployment, Market};

const ASSETS_PER_DEX: u64 = 10_000;

/// The names of the created DEXes. A disabled DEX keeps its row and its name.
pub(super) fn names(deployment: Option<&Deployment>) -> Vec<String> {
    deployment
        .into_iter()
        .flat_map(Deployment::hip3_dexes)
        .filter_map(|slot| Some(hip3(slot)?.1.name.clone()))
        .collect()
}

/// The coins of each created DEX, as the registry holds them (`abc:FOO`).
pub(super) fn coins(deployment: Option<&Deployment>) -> BTreeMap<String, Vec<String>> {
    deployment
        .into_iter()
        .flat_map(Deployment::hip3_dexes)
        .filter_map(|slot| {
            let records = &slot.clearinghouse.house.metadata.assets.records;
            Some((hip3(slot)?.1.name.clone(), records.iter().map(|r| text(&r.name)).collect()))
        })
        .collect()
}

/// The rows of `perpDexs`: Main is `None`, a created DEX the projection `0x2f14cd0` of its row.
pub(crate) fn rows<'a>(created: impl Iterator<Item = &'a PerpDexSlot<Market>>) -> Vec<Option<PerpDexSnapshot>> {
    std::iter::once(None).chain(created.map(row)).collect()
}

fn row(slot: &PerpDexSlot<Market>) -> Option<PerpDexSnapshot> {
    let (_, schema) = hip3(slot)?;
    Some(PerpDexSnapshot {
        name: schema.name.clone(),
        full_name: schema.full_name.clone(),
        deployer: schema.deployer,
        oracle_updater: schema.oracle_updater,
        fee_recipient: schema.fee_recipient,
        asset_to_streaming_oi_cap: coin_caps(slot, schema),
        sub_deployers: schema
            .sub_deployers
            .permissions
            .iter()
            .map(|(&action, users)| (variant(action), users.clone()))
            .collect(),
        // The three maps of the funding row (+0x60, +0xa8, +0xf0) are empty in a new DEX, and
        // this engine refuses the actions that write them.
        ..PerpDexSnapshot::default()
    })
}

/// The payload of `perpDexLimits` for a created DEX (`0x297b99e`).
pub(crate) fn limits(slot: &PerpDexSlot<Market>) -> Option<PerpDexLimitsSnapshot> {
    let (limits, schema) = hip3(slot)?;
    let coin_to_oi_cap = coin_caps(slot, schema).into_iter().map(|(coin, cap)| (coin, wire_amount(cap))).collect();
    Some(PerpDexLimitsSnapshot {
        total_oi_cap: wire_amount(usd(limits.total_oi_cap2)),
        // The only one that is not divided (`0x297ba69`).
        oi_sz_cap_per_perp: wire_amount(limits.oi_sz_cap_per_perp as f64),
        max_transfer_ntl: wire_amount(usd(limits.max_transfer_ntl2)),
        coin_to_oi_cap,
    })
}

/// The names of `perpsAtOpenInterestCap` for a DEX with the open interest `sizes` by asset
/// (`0x2eed380`). #115 panics where this is `None`: an asset without a price, or a cap of 2^63.
pub(crate) fn at_open_interest_cap(
    slot: &PerpDexSlot<Market>,
    sizes: &BTreeMap<u64, i64>,
) -> Option<BTreeSet<String>> {
    let house = &slot.clearinghouse.house;
    let records = &house.metadata.assets.records;
    let prices: Vec<i64> = house.oracle.iter().map(|lanes| lanes[1].values[0] as i64).collect();
    let interest = OpenInterest {
        pdi: slot.pdi.0 as u64,
        assets: records.len(),
        prices: &prices,
        sizes,
    };
    let capped = interest.at_cap(&slot.metadata).ok()?;
    Some(capped.into_iter().map(|local| text(&records[local].name)).collect())
}

fn hip3(slot: &PerpDexSlot<Market>) -> Option<(&Hip3Limits, &Hip3Schema)> {
    match &slot.metadata {
        DexMetadata::Hip3 { limits, schema, .. } => Some((limits, schema)),
        DexMetadata::Main { .. } => None,
    }
}

/// The caps by coin (`0x2eeb760`, `0x2eeda60`). #115 collects them into a map with the name as
/// the key, so they have the order of the names. An asset the DEX does not have has no name.
fn coin_caps(slot: &PerpDexSlot<Market>, schema: &Hip3Schema) -> Vec<(String, f64)> {
    let records = &slot.clearinghouse.house.metadata.assets.records;
    let name = |asset: u64| {
        let same_dex = asset / ASSETS_PER_DEX == slot.pdi.0 as u64;
        let record = records.get((asset % ASSETS_PER_DEX) as usize).filter(|_| same_dex);
        record.map_or_else(String::new, |record| text(&record.name))
    };
    let by_name: BTreeMap<_, _> = schema.asset_to_oi_cap.iter().map(|(&asset, &cap)| (name(asset), usd(cap))).collect();
    by_name.into_iter().collect()
}

fn usd(units: u64) -> f64 {
    units as f64 / 1e6
}

fn text(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

fn variant(action: Action) -> Variant {
    match action {
        Action::Hip3StarModifyApproval => Variant::Hip3Star(Star::ModifyApproval),
        Action::Hip3StarModifyBackstopLiquidatorApproval => Variant::Hip3Star(Star::ModifyBackstopLiquidatorApproval),
        Action::Hip3StarSetReduceOnly => Variant::Hip3Star(Star::SetReduceOnly),
        Action::Hip3StarCancel => Variant::Hip3Star(Star::Cancel),
        Action::Hip3StarCancelAll => Variant::Hip3Star(Star::CancelAll),
        Action::Hip3StarOrder => Variant::Hip3Star(Star::Order),
        Action::Hip3StarSendAsset => Variant::Hip3Star(Star::SendAsset),
        Action::Hip3StarSetOracle => Variant::Hip3Star(Star::SetOracle),
        Action::RegisterAsset => Variant::RegisterAsset,
        Action::SetOracle => Variant::SetOracle,
        Action::InsertMarginTable => Variant::InsertMarginTable,
        Action::SetFeeRecipient => Variant::SetFeeRecipient,
        Action::HaltTrading => Variant::HaltTrading,
        Action::SetMarginTableIds => Variant::SetMarginTableIds,
        Action::SetOpenInterestCaps => Variant::SetOpenInterestCaps,
        Action::SetFundingMultipliers => Variant::SetFundingMultipliers,
        Action::SetMarginModes => Variant::SetMarginModes,
        Action::SetDeployerFees => Variant::SetDeployerFees,
        Action::SetFundingInterestRates => Variant::SetFundingInterestRates,
        Action::DisableDex => Variant::DisableDex,
        Action::SetPerpAnnotation => Variant::SetPerpAnnotation,
        Action::MigrateDexQuoteToken => Variant::MigrateDexQuoteToken,
        Action::SetFundingClamps => Variant::SetFundingClamps,
    }
}
