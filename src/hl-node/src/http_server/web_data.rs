//! `webData2` and `webData3` from the state of this engine.
//!
//! `0x2b807f0` reads the user fields of both. `0x2b7d0a0` adds the first DEX to
//! `webData2`, and `0x2a391b0` one row per DEX to `webData3`:
//! `research/work-items/RE-015-i3921-web-data-state-115`. That packet has no
//! TWAP, so `webData2` has no reply with one. Both refuse deposits in a vault
//! with child vaults, loans or incomplete position data.

use std::collections::BTreeMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::LazyLock;

use info_api::response::extended::LeadingVaultEntry;
use info_api::response::web_data::{
    WebData2Nested, WebData2Reply, WebData3PerpDexState, WebData3Reply, WebData3UserState, WebUserRow,
    WebUserTables, is_replaced_user, web_data2_open_order_limit,
};

use super::deployed_dexs::at_open_interest_cap;
use crate::engine::NodeEngine;
use crate::perp_deploy::Deployment;
use crate::perp_ledger::PerpLedger;

/// The user whose state the replies show. `0x4230ba0` draws 20 random bytes once per process, and
/// that user, who holds nothing, is read in place of the two replaced ones (`replaced_user.tsv`).
fn state_user(user: &[u8; 20]) -> [u8; 20] {
    static STAND_IN: LazyLock<[u8; 20]> = LazyLock::new(|| {
        let random = RandomState::new();
        std::array::from_fn(|i| random.hash_one(i) as u8)
    });
    if is_replaced_user(user) { *STAND_IN } else { *user }
}

/// `user` is that of the request, which the reply names.
fn user_state(eng: &NodeEngine, user: &[u8; 20]) -> Result<WebData3UserState, &'static str> {
    let key = &state_user(user);
    let ledger_cents = eng.cum_ledger_cents(key).ok_or("moves of this user from before the ledger was kept")?;
    // Accounts have no class here, and no vote can set the two switches.
    let row = WebUserRow { ledger_cents, account_class: 0 };
    let tables = WebUserTables {
        time_ms: eng.exchange_time_ms().try_into().map_err(|_| "block time out of range")?,
        agents: eng.main_agent(key).map(|agent| (*key, agent)).into_iter().collect(),
        spot_dusting_opt_outs: eng.opted_out_of_spot_dusting(key).then_some(*key).into_iter().collect(),
        users: BTreeMap::from([(*key, row)]),
        vaults: eng.is_vault(key).then_some(*key).into_iter().collect(),
        ..WebUserTables::default()
    };
    Ok(WebData3UserState { user: *user, ..tables.user_state(*key) })
}

/// One row per DEX. Main uses the set from `GlobalVote::l` (RE-010-i3919-cap-markets-vote).
/// A created DEX has no trades here, so
/// its assets are tested without open interest (RE-012-i11361-capped-perps).
pub(super) fn web_data3(eng: &NodeEngine, user: &[u8; 20]) -> Result<String, &'static str> {
    // `0x2b80e80` gives vaults to the first DEX only.
    let (leading_vaults, total_vault_equity) = eng.web_data_vaults(&state_user(user))?;
    let perps_at_open_interest_cap = super::main_capped_perps(eng.perps()).ok_or("unknown capped market")?;
    let mut perp_dex_states =
        vec![WebData3PerpDexState { total_vault_equity, perps_at_open_interest_cap, leading_vaults }];
    for slot in eng.deployment().into_iter().flat_map(Deployment::hip3_dexes) {
        let perps_at_open_interest_cap =
            at_open_interest_cap(slot, &BTreeMap::new()).ok_or("a price of a DEX is not usable")?;
        perp_dex_states.push(WebData3PerpDexState { perps_at_open_interest_cap, ..Default::default() });
    }
    Ok(WebData3Reply { user_state: user_state(eng, user)?, perp_dex_states }.to_json())
}

/// `0x2b7d0a0` reads the first DEX only: created ones do not change the reply.
pub(super) fn web_data2(eng: &NodeEngine, user: &[u8; 20]) -> Result<String, String> {
    let state = user_state(eng, user)?;
    let user = &state_user(user);
    if eng.has_twaps() {
        return Err("a user with TWAP orders is not answered".into());
    }
    // A vault here has no child vaults.
    let limit = web_data2_open_order_limit(user, 0);
    if *user == [0xff; 20] && eng.open_orders_for_user(user).len() > limit {
        // `0x2c6f300` stops at 100 orders before it sorts them.
        return Err("the order of the books decides which orders are listed".into());
    }
    let open_orders = crate::open_orders::latest_json(eng, user, limit)?;
    let spot = crate::spot_state::json(eng.spot_tokens(), eng.spot_user_balances(user))?;
    let vaults = eng.web_data_vaults(user)?;
    json(eng.perps(), user, &state, &open_orders, &spot, vaults, eng.exchange_time_ms())
}

fn json(
    perps: &PerpLedger,
    user: &[u8; 20],
    state: &WebData3UserState,
    open_orders: &str,
    spot: &str,
    (leading_vaults, total_vault_equity): (Vec<LeadingVaultEntry>, f64),
    time_ms: u64,
) -> Result<String, String> {
    let meta = super::main_perp_meta_snapshot(perps);
    let capped = super::main_capped_perps(perps).ok_or("unknown capped market")?;
    let mut reply = WebData2Reply::new(state, Default::default(), meta, capped);
    reply.leading_vaults = leading_vaults;
    reply.total_vault_equity = total_vault_equity;
    Ok(reply.to_json_with(WebData2Nested {
        clearinghouse_state: &crate::clearinghouse_state::json(perps, user, "", time_ms)?,
        open_orders,
        spot_state: (spot != NO_SPOT_STATE).then_some(spot),
    }))
}

/// `spotClearinghouseState` without balances.
const NO_SPOT_STATE: &str = r#"{"balances":[]}"#;

#[cfg(test)]
mod tests {
    use clearinghouse::margin_user_state::MarginTier;
    use clearinghouse::spot_clearinghouse::{SpotBalance, SpotClearinghouse, SpotTokenSpec};
    use exchange::action_dispatch::vault::Vault;
    use exchange::perp_trade_limits::TradeTier;
    use info_api::response::extended::OrderTif::*;
    use info_api::response::extended::{FrontendOpenOrderSnapshot, OrderSide, frontend_open_orders_json};
    use node115_base::bucket_guard::BucketGuard;
    use serde::Deserialize;
    use vaults::deposit::DepositorRecord;

    use super::*;
    use crate::leverage::Choice;
    use crate::perp_ledger::PerpMarket;
    use crate::trades::{Held, TradeTerms, Trading};
    use crate::user_vaults::Vaults;

    /// A line of `holdings.jsonl`: state that #115 was interpreted on, and its reply.
    #[derive(Deserialize)]
    struct Vector {
        name: String,
        user: String,
        markets: Vec<(String, u8, u32, u64)>,
        tables: Vec<(u32, Vec<(u64, u8, u64)>)>,
        cash: i64,
        reserved: u64,
        cap: u8,
        positions: Vec<(u32, u8, u32, i64, i64, i64, i64, i64, u64, u32)>,
        tokens: Vec<(String, u8)>,
        balances: Vec<(usize, u64, u64, u64)>,
        orders: Vec<(String, u8, f64, f64, u64, u64, u8, f64, usize, Option<String>)>,
        /// Only in `halted-holdings.jsonl`.
        #[serde(default)]
        halted: std::collections::BTreeSet<u64>,
        body: String,
    }

    const TIME: u64 = 1_775_782_861_789;
    const HOLDINGS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-015-i3921-web-data-state-115/holdings.jsonl"
    ));
    const HALTED: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-012-i11361-live-vote-and-halt-replies/halted-holdings.jsonl"
    ));

    fn read(text: &str) -> impl Iterator<Item = Vector> {
        text.lines().map(|line| serde_json::from_str(line).unwrap())
    }

    fn vectors() -> Vec<Vector> {
        read(HOLDINGS).collect()
    }

    fn bytes<const N: usize>(hex: &str) -> [u8; N] {
        std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
    }

    impl Vector {
        fn perps(&self, user: [u8; 20]) -> PerpLedger {
            let mut perps = PerpLedger::default();
            perps.halted.extend(&self.halted);
            for (name, sz_decimals, margin_table, mark_px) in self.markets.clone() {
                perps.markets.push(PerpMarket { name, sz_decimals, margin_table, oracle_px: 1, mark_px });
            }
            for (id, tiers) in &self.tables {
                let tier = |&(lower_bound, max_leverage, maintenance_deduction): &_| TradeTier {
                    margin: MarginTier { lower_bound, max_leverage, maintenance_deduction },
                    cap: None,
                };
                perps.margin_tables.insert(*id, tiers.iter().map(tier).collect());
            }
            perps.balances.insert(user, self.cash);
            if self.reserved != 0 {
                perps.reserve(user, self.reserved);
            }
            let terms = TradeTerms {
                fee_rates: [0.0; 2],
                quote_price: 1.0,
                fee_shares: vec![],
                fee_remainder: [9; 20],
                max_withdraw_leverage: self.cap,
            };
            let mut trading = Trading::new(terms, BucketGuard::new(0), BucketGuard::new(0));
            for &(asset, isolated, leverage, isolated_balance, size, all, open, change, entry_value, margin_table) in
                &self.positions
            {
                let choice = Choice { is_cross: isolated == 0, leverage, margin_table };
                perps.leverages.insert((user, asset.into()), choice);
                let funding = [all, open, change];
                trading.hold(user, asset, Held { size, entry_value, funding, isolated_balance });
            }
            perps.trading = Some(trading);
            perps
        }

        fn spot(&self, user: [u8; 20]) -> String {
            let tokens: Vec<_> = self
                .tokens
                .iter()
                .map(|(name, wei_decimals)| SpotTokenSpec {
                    name: name.clone(),
                    sz_decimals: 0,
                    wei_decimals: *wei_decimals,
                })
                .collect();
            let balances = self.balances.iter().map(|&(token, total, hold, entry_ntl)| {
                (token, SpotBalance { total, hold, entry_ntl })
            });
            let mut spot = SpotClearinghouse::new();
            spot.user_states.insert(user, balances.collect());
            crate::spot_state::json(&tokens, spot.user_balances(&state_user(&user))).unwrap()
        }
    }

    /// The whole reply equals that of #115 if all margin tables are built in, which `meta`
    /// needs here. The nested replies are compared in any case.
    #[test]
    fn positions_and_spot_balances_are_answered_as_by_0x2b7d0a0() {
        let (mut whole, mut positions, mut spots) = (0, 0, 0);
        for vector in vectors() {
            if !vector.orders.is_empty() {
                continue;
            }
            let user = bytes(&vector.user);
            let (perps, spot, key) = (vector.perps(user), vector.spot(user), state_user(&user));
            let state = WebUserTables { time_ms: TIME as i64, ..Default::default() }.user_state(user);
            let nested = crate::clearinghouse_state::json(&perps, &key, "", TIME).expect(&vector.name);
            let (head, rest) = vector.body.split_once(r#","leadingVaults""#).unwrap();
            assert_eq!(format!(r#"{{"clearinghouseState":{nested}"#), head, "{}", vector.name);
            match rest.split_once(r#","spotState":"#) {
                Some((_, expected)) => assert_eq!(format!("{spot}}}"), expected, "{}", vector.name),
                None => assert_eq!(spot, NO_SPOT_STATE, "{}", vector.name),
            }
            if vector.tables.is_empty() {
                assert_eq!(json(&perps, &key, &state, "[]", &spot, Default::default(), TIME).unwrap(), vector.body, "{}", vector.name);
                whole += 1;
            }
            positions += vector.positions.len();
            spots += usize::from(spot != NO_SPOT_STATE);
        }
        println!("{whole} whole replies, {positions} positions, {spots} spot states");
        assert!(whole > 20 && positions > 100 && spots > 20);
    }

    /// The whole reply for markets that are halted, also with a position in one.
    #[test]
    fn halted_markets_are_marked_as_by_0x2b7d0a0() {
        let (mut marked, mut held) = (0, 0);
        for vector in read(HALTED) {
            let user = bytes(&vector.user);
            let (perps, spot) = (vector.perps(user), vector.spot(user));
            let state = WebUserTables { time_ms: TIME as i64, ..Default::default() }.user_state(user);
            let reply = json(&perps, &user, &state, "[]", &spot, Default::default(), TIME).unwrap();
            assert_eq!(reply, vector.body, "{}", vector.name);
            marked += reply.matches(r#","isDelisted":true"#).count();
            held += vector.positions.iter().filter(|row| vector.halted.contains(&row.0.into())).count();
        }
        assert_eq!((marked, held), (11, 6));
    }

    /// A line of `vaults.jsonl`.
    #[derive(Deserialize)]
    struct VaultVector {
        name: String,
        user: String,
        cash: i64,
        price: f64,
        vaults: Vec<VaultRow>,
        web_data2: String,
        web_data3: String,
    }

    #[derive(Deserialize)]
    struct VaultRow {
        key: String,
        leader: String,
        closed: u8,
        name: String,
        mode: u32,
        cash: i64,
        held: u64,
        entries: Vec<(String, f64)>,
    }

    #[test]
    fn vaults_are_answered_as_by_0x2b80e80() {
        let (mut leading, mut deposits) = (0, 0);
        let vectors = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../research/work-items/RE-015-i3921-web-data-state-115/vaults.jsonl"
        ));
        for vector in vectors.lines().map(|line| serde_json::from_str::<VaultVector>(line).unwrap()) {
            let user = bytes(&vector.user);
            let terms = TradeTerms {
                fee_rates: [0.0; 2],
                quote_price: vector.price,
                fee_shares: vec![],
                fee_remainder: [9; 20],
                max_withdraw_leverage: 5,
            };
            // The interpreted DEX has no markets, and this one needs one to be there.
            let market = PerpMarket { name: "A".into(), sz_decimals: 0, margin_table: 3, oracle_px: 1, mark_px: 1 };
            let mut perps = PerpLedger::default();
            perps.markets.push(market);
            perps.trading = Some(Trading::new(terms, BucketGuard::new(0), BucketGuard::new(0)));
            perps.balances.insert(user, vector.cash);
            let mut spot = SpotClearinghouse::new();
            let mut vaults = Vaults::default();
            for row in vector.vaults {
                let address = bytes(&row.key);
                perps.balances.insert(address, row.cash);
                if row.held != 0 {
                    let balance = |total| SpotBalance { total, hold: 0, entry_ntl: 0 };
                    let held = [(0, balance(row.held)), (1, balance(777_777_777))];
                    spot.user_states.insert(address, held.into());
                }
                let entry = |(who, weight): (String, f64)| {
                    let entry =
                        DepositorRecord { weight, deposited_u64: 0, net_i64: 0, mid: [0; 12], timestamp_aux: [0; 12] };
                    (bytes(&who), entry)
                };
                vaults.insert_row(Vault {
                    address,
                    leader: bytes(&row.leader),
                    mode: row.mode,
                    name: row.name,
                    closed: row.closed == 1,
                    entries: row.entries.into_iter().map(entry).collect(),
                    ..Default::default()
                });
            }
            let key = state_user(&user);
            let (leads, total) = vaults.web_data(&key, &perps, &spot).expect(&vector.name);
            leading += leads.len();
            deposits += usize::from(total != 0.0);

            let tables = WebUserTables {
                time_ms: TIME as i64,
                vaults: vaults.get(&user).is_some().then_some(user).into_iter().collect(),
                ..Default::default()
            };
            let user_state = tables.user_state(user);
            perps.markets.clear();
            let reply = json(&perps, &key, &user_state, "[]", NO_SPOT_STATE, (leads.clone(), total), TIME);
            assert_eq!(reply.unwrap(), vector.web_data2, "{}", vector.name);
            let first =
                WebData3PerpDexState { leading_vaults: leads, total_vault_equity: total, ..Default::default() };
            let reply = WebData3Reply { user_state, perp_dex_states: vec![first, Default::default()] };
            assert_eq!(reply.to_json(), vector.web_data3, "{}", vector.name);
        }
        println!("{leading} leading vaults, {deposits} users with deposits");
        assert!(leading > 20 && deposits > 15);
    }

    /// The latest orders come first, and at most as many as the limit says.
    #[test]
    fn open_orders_are_cut_as_by_0x2b7d0a0() {
        let mut seen = Vec::new();
        for vector in vectors().into_iter().filter(|vector| !vector.orders.is_empty()) {
            let user = bytes(&vector.user);
            let state = WebUserTables { time_ms: TIME as i64, ..Default::default() }.user_state(user);
            let clearinghouse = crate::clearinghouse_state::json(&PerpLedger::default(), &user, "", TIME).unwrap();
            let mut reply = WebData2Reply::new(&state, Default::default(), Default::default(), Default::default());
            let tifs = [Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket];
            reply.open_orders = vector
                .orders
                .into_iter()
                .map(|(coin, side, limit_px, sz, oid, timestamp, reduce_only, orig_sz, tif, cloid)| {
                    FrontendOpenOrderSnapshot {
                        coin,
                        side: [OrderSide::Buy, OrderSide::Sell][usize::from(side)],
                        limit_px,
                        sz,
                        oid,
                        timestamp,
                        trigger_condition: "N/A".into(),
                        is_trigger: false,
                        trigger_px: 0.0,
                        children: vec![],
                        is_position_tpsl: false,
                        reduce_only: reduce_only == 1,
                        order_type: "Limit".into(),
                        orig_sz,
                        tif: Some(tifs[tif]),
                        cloid: cloid.map(|cloid| bytes(&cloid)),
                    }
                })
                .collect();
            let all = reply.open_orders.len();
            reply.open_orders.truncate(web_data2_open_order_limit(&user, 0));
            let nested = WebData2Nested {
                clearinghouse_state: &clearinghouse,
                open_orders: &frontend_open_orders_json(&reply.open_orders),
                spot_state: None,
            };
            assert_eq!(reply.to_json_with(nested), vector.body, "{}", vector.name);
            seen.push((all, reply.open_orders.len()));
        }
        assert_eq!(seen, [(1, 1), (3, 3), (101, 100)]);
    }
}
