//! Named spotMeta projection at node #115 0x2667140.
//! See RE-012-i11361-named-spot-meta for the two Exchange layouts.

use super::unpack;
use chrono::{Datelike, Timelike};
use info_api::response::WireDateTime;
use info_api::response::spot_meta::{
    EvmContract, SpotMarketSnapshot, SpotMetaSnapshot, SpotTokenDebugDetails, SpotTokenSnapshot,
};
use node115_abci::state::named_checkpoint_typed::NamedCheckpoint;
use std::collections::{BTreeMap, BTreeSet};

fn side_number(token: u64, outcomes: &BTreeMap<u64, u64>, sides: &BTreeMap<u64, [u64; 2]>) -> Option<u64> {
    let id = *outcomes.get(&token)?;
    let [a, b] = *sides.get(&id)?;
    (token == a || token == b).then(|| id.saturating_mul(10).saturating_add(u64::from(a != token)))
}

// 0x2667ca2..0x2667f85. Only the market name goes through the spot
// index offset. Saturation here is visible when the outcome ID is large.
fn market_name(index: u64, side: Option<u64>) -> String {
    match side.map_or(index, |n| n.saturating_add(100_000_000)) {
        0 => "PURR/USDC".to_owned(),
        n @ 1..100_000_000 => format!("@{n}"),
        n => format!("#{}", n - 100_000_000),
    }
}

pub(crate) fn snapshot(state: &NamedCheckpoint, debug: bool) -> Result<SpotMetaSnapshot, String> {
    let meta = &state.locus.scl.meta;
    let ranges = &state.trackers.hyperliquidity.as_ref().ok_or("missing hyperliquidity")?.spot_to_range;
    let outcomes: BTreeMap<_, _> = meta.outr.tto.0.iter().copied().collect();
    let sides: BTreeMap<_, _> = meta.outr.ots.0.iter()
        .map(|(id, row)| (*id, [row.sides.0.token, row.sides.1.token]))
        .collect();
    let canonical: BTreeSet<_> = meta.canonical_tokens2.iter().copied().collect();
    let labels: BTreeMap<_, _> = meta.dtl.0.iter().map(|(user, label)| (user.0, label)).collect();
    let mut seen = vec![false; meta.token_infos.len()];
    let mut tokens = Vec::with_capacity(seen.len());
    let mut universe = Vec::new();
    for (id, &index) in &meta.token_id_to_token {
        let i = usize::try_from(index).map_err(|_| "spot token index out of range")?;
        let slot = seen.get_mut(i).ok_or("unknown spot token index")?;
        if std::mem::replace(slot, true) {
            return Err("multiple IDs for one spot token".into());
        }
        if !debug && (meta.outr.utd.contains(&index) || outcomes.contains_key(&index)) {
            continue;
        }
        let t = &meta.token_infos[i];
        let is_canonical = canonical.contains(&index);
        for spot in &t.spots {
            let pair = usize::try_from(spot.0).map_err(|_| "spot index out of range")?;
            let (base, quote) = meta.spot_infos.get(pair).ok_or("unknown spot market")?.tokens;
            if base >= meta.token_infos.len() as u64 || quote >= meta.token_infos.len() as u64 {
                return Err("unknown spot market token".into());
            }
            // 0x2667a9b..0x2667b1b. A present key with a null range
            // counts. Debug mode does not bypass this lookup.
            if quote == 0 && !ranges.contains_key(spot) {
                continue;
            }
            universe.push(SpotMarketSnapshot {
                tokens: [base, quote],
                name: market_name(spot.0, side_number(base, &outcomes, &sides)),
                index: spot.0,
                is_canonical,
            });
        }
        let at = unpack(words!(t.deploy_time)).ok_or("invalid token deployment time")?;
        let deploy_time = WireDateTime::new(
            at.year(), at.month() as u8, at.day() as u8,
            at.hour() as u8, at.minute() as u8, at.second() as u8, at.nanosecond(),
        );
        let deployer = t.deployer.as_ref().map(|user| user.0);
        tokens.push(SpotTokenSnapshot {
            name: if i == 0 {
                "USDC".into()
            } else if let Some(side) = side_number(index, &outcomes, &sides) {
                format!("+{side}")
            } else {
                t.spec.name.clone()
            },
            sz_decimals: t.spec.sz_decimals.0,
            wei_decimals: t.spec.wei_decimals.0,
            index,
            token_id: id.0,
            is_canonical,
            evm_contract: t.evm_contract.as_ref().map(|contract| EvmContract {
                address: contract.address.0,
                extra_wei_decimals: contract.evm_extra_wei_decimals.0,
            }),
            full_name: t.full_name.clone(),
            // Unsigned conversion followed by divsd at 0x2667859.
            deployer_trading_fee_share: t.deployer_trading_fee_share as f64 / 100_000.0,
            deployer_label: deployer.and_then(|user| labels.get(&user).copied().cloned()),
            debug_details: Some(SpotTokenDebugDetails { deployer, deploy_time }),
        });
    }
    if seen.contains(&false) {
        return Err("missing spot token ID".into());
    }
    // Keep repeated market references, including the referring token's
    // canonical flag, in token-ID order within each index.
    universe.sort_by_key(|market| market.index);
    tokens.sort_by_key(|token| token.index);
    Ok(SpotMetaSnapshot { universe, tokens })
}
