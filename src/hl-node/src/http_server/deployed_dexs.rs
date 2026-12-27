//! `/info` replies about the DEXes that a signed `perpDeploy` created. Evidence:
//! `research/work-items/RE-012-i11361-deployed-dex-replies` and, for `meta` and the margin tables,
//! `research/work-items/RE-012-i11361-deployed-dex-meta` and `RE-012-i11361-deployed-dex-settings`.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{Datelike, NaiveDate};
use clearinghouse::margin_table_registration::RawMarginTier;
use dex_registry::metadata_reader::{GrowthMode, Stamp};
use dex_registry::registry::{PerpDexSlot, asset::AssetRecord, deployer_fees::deployer_fees, funding::FundingSetting};
use dex_registry::schema::{DexMetadata, Hip3Limits, Hip3Schema};
use dex_registry::sub_deployers::Hip3DeployAction as Action;
use exchange::{annotation::Annotation, perp_caps::OpenInterest};
use info_api::handler::{PerpGrowthMode, PerpMarginMode, PerpMetaEntry, PerpMetaSnapshot};
use info_api::response::extended::{
    AssetAnnotationSnapshot, FIRST_CUSTOM_MARGIN_TABLE_ID, Hip3StarSubDeployerVariant as Star, MarginTableSnapshot,
    MarginTierEntry, PerpDexLimitsSnapshot, PerpDexSnapshot, SubDeployerVariant as Variant,
};
use info_api::response::{WireDateTime, wire_amount};

use crate::perp_deploy::{Deployment, Market, margin_tables};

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
        // The three maps of the funding row (+0x60, +0xa8, +0xf0).
        asset_to_funding_multiplier: funding(slot, FundingSetting::Multiplier),
        asset_to_funding_interest_rate: funding(slot, FundingSetting::InterestRate),
        asset_to_funding_clamp: funding(slot, FundingSetting::Clamp),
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

/// The margin table `id` of a created DEX (`0x297c430`, `0x3c43150`): a built-in one, or one of the
/// tables that the DEX holds, which start with 50.
pub(crate) fn margin_table(slot: &PerpDexSlot<Market>, id: u32) -> Option<MarginTableSnapshot> {
    if id >= FIRST_CUSTOM_MARGIN_TABLE_ID {
        let mut tables = custom_tables(slot).into_iter();
        return tables.find_map(|(held, table)| (held == id).then_some(table));
    }
    let tier = |id| MarginTierEntry { lower_bound: "0.0".into(), max_leverage: id };
    let margin_tiers = (id != 0).then(|| tier(id as u8)).into_iter().collect();
    Some(MarginTableSnapshot { description: String::new(), margin_tiers })
}

fn custom_tables(slot: &PerpDexSlot<Market>) -> Vec<(u32, MarginTableSnapshot)> {
    let tier = |tier: RawMarginTier| MarginTierEntry {
        lower_bound: wire_amount(usd(tier.lower_bound)),
        max_leverage: tier.max_leverage.get(),
    };
    margin_tables::rows(&slot.clearinghouse.house.metadata.tables)
        .into_iter()
        .map(|(id, table)| {
            let margin_tiers = table.tiers().into_iter().map(tier).collect();
            (id, MarginTableSnapshot { description: table.0.name.clone(), margin_tiers })
        })
        .collect()
}

/// The payload of `meta` for a created DEX (`0x2f18a60`), or `None` for a table that #115 would not
/// find either.
pub(crate) fn meta(slot: &PerpDexSlot<Market>) -> Option<PerpMetaSnapshot> {
    // `0x449d7f0`: a Star DEX (the word at +0x408) has fixed settings. Else an asset has what its deployer
    // or a vote has set (row +0x3c0), or the default.
    let star = matches!(slot.metadata, DexMetadata::Hip3 { ss: Some(_), .. });
    let set = if star { Vec::new() } else { deployer_fees(&slot.metadata)? };
    let market = &slot.clearinghouse;
    let entry = |(id, record): (u64, &AssetRecord)| {
        let table = margin_table(slot, record.key)?;
        let (growth_mode, fee_scale, changed) = match set.iter().find(|(asset, _)| *asset == id) {
            Some((_, state)) => (growth_mode(state.gm), state.fs, state.lct),
            None if star => (PerpGrowthMode::Enabled, 5.0, None),
            None => (PerpGrowthMode::Disabled, 1.0, None),
        };
        Some(PerpMetaEntry {
            name: text(&record.name),
            sz_decimals: record.decimals,
            // A table without tiers counts as 3 (`0x2f18499`).
            max_leverage: table.margin_tiers.first().map_or(3, |tier| tier.max_leverage),
            margin_table_id: record.key,
            only_isolated: record.flag != 0,
            is_delisted: market.halted().contains(&id),
            margin_mode: match record.flag {
                0 => PerpMarginMode::Normal,
                1 => PerpMarginMode::NoCross,
                _ => PerpMarginMode::StrictIsolated,
            },
            growth_mode,
            last_fee_scale_change_time: match changed {
                Some(at) => Some(wire_time(at)?),
                None => None,
            },
            deployer_fee_scale: Some(fee_scale),
        })
    };
    let first = slot.pdi.0 as u64 * ASSETS_PER_DEX;
    Some(PerpMetaSnapshot {
        universe: (first..).zip(&market.house.metadata.assets.records).map(entry).collect::<Option<_>>()?,
        margin_tables: custom_tables(slot),
        collateral_token: market.collateral,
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

/// The values by coin (`0x2eeb760`, `0x2eeda60`). #115 collects them into a map with the name as
/// the key, so they have the order of the names. An asset the DEX does not have has no name.
fn by_coin<T>(slot: &PerpDexSlot<Market>, values: impl Iterator<Item = (u64, T)>) -> BTreeMap<String, T> {
    let records = &slot.clearinghouse.house.metadata.assets.records;
    let name = |asset: u64| {
        let same_dex = asset / ASSETS_PER_DEX == slot.pdi.0 as u64;
        let record = records.get((asset % ASSETS_PER_DEX) as usize).filter(|_| same_dex);
        record.map_or_else(String::new, |record| text(&record.name))
    };
    values.map(|(asset, value)| (name(asset), value)).collect()
}

fn coin_caps(slot: &PerpDexSlot<Market>, schema: &Hip3Schema) -> Vec<(String, f64)> {
    let caps = schema.asset_to_oi_cap.iter().map(|(&asset, &cap)| (asset, usd(cap)));
    by_coin(slot, caps).into_iter().collect()
}

fn funding(slot: &PerpDexSlot<Market>, setting: FundingSetting) -> Vec<(String, f64)> {
    let values = slot.clearinghouse.funding.entries(setting).iter().copied();
    by_coin(slot, values).into_iter().collect()
}

/// The annotations of all created DEXes by coin (state +0x4638, map +0x1e0 of each row). The
/// two lists of #115 (`0x2cf9fd0`, `0x2cfa1e0`) are sorted by the coin.
pub(super) fn annotations(deployment: Option<&Deployment>) -> BTreeMap<String, AssetAnnotationSnapshot> {
    let snapshot = |a: &Annotation| AssetAnnotationSnapshot {
        category: a.category.clone(),
        description: a.description.clone(),
        display_name: a.display_name.clone(),
        keywords: a.keywords.clone(),
    };
    deployment
        .into_iter()
        .flat_map(Deployment::hip3_dexes)
        .flat_map(|slot| by_coin(slot, slot.clearinghouse.annotations.iter().map(|(&asset, a)| (asset, snapshot(a)))))
        .collect()
}

fn growth_mode(mode: GrowthMode) -> PerpGrowthMode {
    match mode {
        GrowthMode::Enabled => PerpGrowthMode::Enabled,
        GrowthMode::Disabled => PerpGrowthMode::Disabled,
        GrowthMode::Blocked => PerpGrowthMode::Blocked,
    }
}

fn wire_time(at: Stamp) -> Option<WireDateTime> {
    let date = NaiveDate::from_yo_opt(at.year, at.ordinal.into())?;
    let [month, day] = [date.month(), date.day()].map(|part| part as u8);
    let [hour, minute, second] = [at.secs / 3_600, at.secs / 60 % 60, at.secs % 60].map(|part| part as u8);
    Some(WireDateTime::new(at.year, month, day, hour, minute, second, at.nanos))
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
