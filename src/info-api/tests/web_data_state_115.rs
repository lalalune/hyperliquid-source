//! The state readers of `webData2` (`0x2b7d0a0`) and `webData3` (`0x2b807f0`) against the
//! interpreted runs of `research/work-items/RE-015-i3921-web-data-state-115`.

use std::collections::BTreeSet;

use info_api::handler::{PerpMetaEntry, PerpMetaSnapshot};
use info_api::response::extended::{ClearinghouseStateReply, MarginSummaryReply};
use info_api::response::web_data::{
    web_data2_open_order_limit, WebData2Reply, WebData3PerpDexState, WebData3Reply, WebUserRow,
    WebUserTables,
};

const WEB_DATA3: &str =
    include_str!("../../../research/work-items/RE-015-i3921-web-data-state-115/vectors.tsv");
const WEB_DATA2: &str =
    include_str!("../../../research/work-items/RE-015-i3921-web-data-state-115/web_data2.tsv");

fn address(hex: &str) -> [u8; 20] {
    assert_eq!(hex.len(), 40, "{hex}");
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn addresses(cell: &str) -> BTreeSet<[u8; 20]> {
    cell.split(',').filter(|key| !matches!(*key, "" | "-")).map(address).collect()
}

/// The columns user, clock_ms, agent, row, flags, opt_out, vaults.
fn tables(cells: &[&str]) -> ([u8; 20], WebUserTables) {
    let mut tables = WebUserTables {
        time_ms: cells[1].parse().unwrap(),
        spot_dusting_opt_outs: addresses(cells[5]),
        vaults: addresses(cells[6]),
        portfolio_margin_disabled: cells[4].starts_with('1'),
        dex_abstraction_disabled: cells[4].ends_with('1'),
        // The value that both scripts put into the lazy cell.
        placeholder_user: std::array::from_fn(|i| 0x50 + i as u8),
        ..Default::default()
    };
    if let [user, agent, until] = cells[2].split('/').collect::<Vec<_>>()[..] {
        tables.agents.insert(address(user), (address(agent), until.parse().ok()));
    }
    if let [user, ledger, class] = cells[3].split('/').collect::<Vec<_>>()[..] {
        let row = WebUserRow {
            ledger_cents: ledger.parse().unwrap(),
            account_class: class.parse().unwrap(),
        };
        tables.users.insert(address(user), row);
    }
    (address(cells[0]), tables)
}

#[test]
fn the_user_state_matches_node_115() {
    let mut rows = 0;
    for line in WEB_DATA3.lines().skip(1) {
        let cells: Vec<_> = line.split('\t').collect();
        let (user, tables) = tables(&cells[1..]);
        let reply = WebData3Reply {
            user_state: tables.user_state(user),
            perp_dex_states: vec![WebData3PerpDexState::default(); cells[8].parse().unwrap()],
        };
        assert_eq!(cells[9], "200");
        assert_eq!(reply.to_json(), cells[10], "{}", cells[0]);
        rows += 1;
    }
    assert_eq!(rows, 64);
}

#[test]
fn web_data2_matches_node_115_for_users_without_positions() {
    let mut rows = 0;
    for line in WEB_DATA2.lines().skip(1) {
        let cells: Vec<_> = line.split('\t').collect();
        let (user, tables) = tables(&cells[1..]);
        let universe: Vec<_> = cells[8]
            .split(',')
            .filter(|market| *market != "-")
            .map(|market| {
                let [name, table, decimals] = market.split('/').collect::<Vec<_>>()[..] else {
                    panic!("{market}")
                };
                PerpMetaEntry {
                    name: name.into(),
                    sz_decimals: decimals.parse().unwrap(),
                    max_leverage: table.parse().unwrap(), // a built-in table has its own id
                    margin_table_id: table.parse().unwrap(),
                    ..Default::default()
                }
            })
            .collect();
        let capped = cells[9]
            .split(',')
            .filter(|index| *index != "-")
            .map(|index| universe[index.parse::<usize>().unwrap()].name.clone())
            .collect();
        let balance = cells[14].parse::<i64>().unwrap_or(0) as f64;
        let usd = |units: f64| info_api::response::wire_amount(units / 1e6).to_string();
        let summary = MarginSummaryReply {
            account_value: usd(balance),
            total_ntl_pos: "0.0".into(),
            total_raw_usd: usd(balance),
            total_margin_used: "0.0".into(),
        };
        let state = tables.user_state(user);
        let clearinghouse = ClearinghouseStateReply {
            margin_summary: summary.clone(),
            cross_margin_summary: summary,
            cross_maintenance_margin_used: "0.0".into(),
            withdrawable: usd(balance.max(0.0)),
            asset_positions: vec![],
            time: state.server_time,
        };
        let meta = PerpMetaSnapshot { universe, ..Default::default() };
        let reply = WebData2Reply::new(&state, clearinghouse, meta, capped);
        assert_eq!(cells[12], "200");
        assert_eq!(reply.to_json(), cells[13], "{}", cells[0]);

        let children = cells[10].parse().unwrap_or(0);
        let limit = web_data2_open_order_limit(&user, children);
        assert_eq!(limit, cells[11].parse::<usize>().unwrap(), "{}", cells[0]);
        rows += 1;
    }
    assert_eq!(rows, 19);
}
