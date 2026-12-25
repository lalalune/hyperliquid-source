//! `webData2` and `webData3` from the state of this engine.
//!
//! `0x2b807f0` reads the user fields of both. `0x2b7d0a0` adds the first DEX to
//! `webData2`, and `0x2a391b0` one row per DEX to `webData3`:
//! `research/work-items/RE-015-i3921-web-data-state-115`. That packet has no
//! user with a vault, a position, an order, a TWAP or a spot balance, so
//! `webData2` has no reply for them, and `webData3` none for vaults.

use std::collections::BTreeMap;

use info_api::response::web_data::{
    WebData2Reply, WebData3PerpDexState, WebData3Reply, WebData3UserState, WebUserRow, WebUserTables,
};

use crate::engine::NodeEngine;

fn user_state(eng: &NodeEngine, user: &[u8; 20]) -> Result<WebData3UserState, &'static str> {
    let ledger_cents = eng.cum_ledger_cents(user).ok_or("moves of this user from before the ledger was kept")?;
    if !eng.leading_vaults(user).is_empty() || !eng.user_vault_equities(user)?.is_empty() {
        return Err("a user with vaults is not answered");
    }
    // Accounts have no class here, and no vote can set the two switches.
    let row = WebUserRow { ledger_cents, account_class: 0 };
    let tables = WebUserTables {
        time_ms: eng.exchange_time_ms().try_into().map_err(|_| "block time out of range")?,
        agents: eng.main_agent(user).map(|agent| (*user, agent)).into_iter().collect(),
        spot_dusting_opt_outs: eng.opted_out_of_spot_dusting(user).then_some(*user).into_iter().collect(),
        users: BTreeMap::from([(*user, row)]),
        vaults: eng.is_vault(user).then_some(*user).into_iter().collect(),
        // Anyone else, who has no rows in these tables.
        placeholder_user: user.map(|byte| !byte),
        ..WebUserTables::default()
    };
    Ok(tables.user_state(*user))
}

/// Main alone, whose set of capped markets no action can fill
/// (RE-012-i11361-oi-cap-and-auction-replies).
pub(super) fn web_data3(eng: &NodeEngine, user: &[u8; 20]) -> Result<String, &'static str> {
    let user_state = user_state(eng, user)?;
    Ok(WebData3Reply { user_state, perp_dex_states: vec![WebData3PerpDexState::default()] }.to_json())
}

pub(super) fn web_data2(eng: &NodeEngine, user: &[u8; 20]) -> Result<String, String> {
    let state = user_state(eng, user)?;
    let perps = eng.perps();
    if !eng.open_orders_for_user(user).is_empty() || !eng.trigger_orders_for_user(user).is_empty() || eng.has_twaps() {
        return Err("a user with orders is not answered".into());
    }
    if !eng.spot_user_balances(user).is_empty() {
        return Err("a user with spot balances is not answered".into());
    }
    if crate::clearinghouse_state::has_positions(perps, user)? {
        return Err("a user with positions is not answered".into());
    }
    let meta = super::main_perp_meta_snapshot(perps);
    let reply = WebData2Reply::new(&state, Default::default(), meta, Default::default());
    Ok(reply.to_json_with(&crate::clearinghouse_state::json(perps, user, "", eng.exchange_time_ms())?))
}
