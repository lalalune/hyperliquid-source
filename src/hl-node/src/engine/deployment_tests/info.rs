//! The `/info` replies about created DEXes, compared with the replies interpreted from #115.
use super::*;
use crate::http_server::{VaultSummaries, active_asset_data, deployed_dexs, handle_info_request};
use crate::info_request;
use crate::perp_deploy::{Market, margin_tables};
use clearinghouse::margin_table_registration::{RawMarginTable, RawMarginTier};
use dex_registry::metadata_reader::{DeployerFeeState, GrowthMode, Stamp};
use dex_registry::reload::fee_payload;
use dex_registry::registry::{
    PerpDexSlot,
    asset::{AssetMetadata, AssetRecord},
    funding::{FundingSetting, FundingValues},
    oracle::{Clearinghouse, OracleLane},
    tables::IndexedMetadata,
};
use dex_registry::schema::{Hip3Schema, Hip3State};
use dex_registry::sub_deployers::Hip3DeployAction;
use info_api::handler::perp_meta_snapshot_json;
use info_api::response::extended::{perp_dex_limits_json, perp_dexs_json, perps_at_open_interest_cap_json};
use serde_json::Value;
use std::sync::{Arc, RwLock};

fn vectors() -> Vec<Value> {
    let text = include_str!("../../../../../research/work-items/RE-012-i11361-deployed-dex-replies/vectors.json");
    serde_json::from_str(text).unwrap()
}

fn address(value: &Value) -> Option<Address> {
    let hex = value.as_str()?;
    Some(std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()))
}

fn list(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().unwrap().iter()
}

/// The state of a DEX that a signed block has just created.
fn new_state(home: &str) -> Hip3State {
    let home = Home::new(home);
    let mut node = home.engine();
    apply(&mut node, OWNER, START, register("xyz", "xyz:NEW", true), Applied);
    match node.deployment().unwrap().dex("xyz").unwrap().metadata {
        DexMetadata::Hip3 { state, .. } => state,
        DexMetadata::Main { .. } => unreachable!(),
    }
}

fn slot(pdi: usize, row: &Value, state: Hip3State) -> PerpDexSlot<Market> {
    let number = |value: &Value| value.as_u64().unwrap();
    let string = |name: &str| row[name].as_str().unwrap().to_owned();
    let mut schema = Hip3Schema {
        name: string("name"),
        full_name: string("full"),
        deployer: address(&row["deployer"]).unwrap(),
        oracle_updater: address(&row["updater"]),
        fee_recipient: address(&row["fee"]),
        asset_to_oi_cap: list(&row["caps"]).map(|pair| (number(&pair[0]), number(&pair[1]))).collect(),
        sub_deployers: Default::default(),
    };
    for entry in list(&row["subs"]) {
        let action = Hip3DeployAction::from_tag(number(&entry[0]) as u8).unwrap();
        schema.sub_deployers.permissions.insert(action, list(&entry[1]).map(|user| address(user).unwrap()).collect());
    }
    let limits = Hip3Limits {
        total_oi_cap2: number(&row["limits"][0]),
        oi_sz_cap_per_perp: number(&row["limits"][1]),
        max_transfer_ntl2: number(&row["limits"][2]),
        ..inputs().limits
    };
    let records = list(&row["assets"]).map(|name| AssetRecord {
        name: name.as_str().unwrap().into(),
        key: 1,
        flag: 0,
        decimals: 2,
    });
    let mut funding = FundingValues::default();
    for (setting, values) in FundingSetting::ALL.into_iter().zip(row["funding"].as_array().into_iter().flatten()) {
        for pair in list(values) {
            funding.insert(setting, number(&pair[0]), pair[1].as_f64().unwrap());
        }
    }
    PerpDexSlot {
        pdi: Pdi(pdi),
        metadata: DexMetadata::Hip3 {
            limits,
            schema: Box::new(schema),
            state,
            backstop_liquidator_state: None,
            ss: None,
            df: None,
        },
        asset_entries: Vec::new(),
        clearinghouse: Market {
            collateral: 0,
            house: Clearinghouse {
                metadata: IndexedMetadata {
                    assets: AssetMetadata { pdi: Pdi(pdi), records: records.collect() },
                    tables: margin_tables::seed(0),
                },
                oracle: Vec::new(),
                tracked: None,
                overrides: None,
            },
            oracle_time: crate::perp_ledger::exchange_time(0).unwrap(),
            funding,
            annotations: Default::default(),
        },
    }
}

#[test]
fn rows_are_written_as_node115_writes_them() {
    let state = new_state("info-rows");
    let mut compared = 0;
    for case in vectors() {
        let slots: Vec<_> =
            list(&case["rows"]).enumerate().skip(1).map(|(pdi, row)| slot(pdi, row, state)).collect();
        assert_eq!(perp_dexs_json(&deployed_dexs::rows(slots.iter())), case["perpDexs"], "{}", case["case"]);
        for (slot, row) in slots.iter().zip(list(&case["rows"]).skip(1)) {
            let want = &case["perpDexLimits"][row["name"].as_str().unwrap()];
            assert_eq!(perp_dex_limits_json(deployed_dexs::limits(slot).as_ref()), *want, "{}", case["case"]);
        }
        compared += 1;
    }
    assert_eq!(compared, 10);
}

/// The rows of `RE-012-i11361-capped-perps`: Main with a stored set, and created DEXes with prices,
/// open interest and caps.
#[test]
fn the_assets_at_their_cap_are_those_of_node115() {
    use serde_json::json;
    const ROWS: &str =
        include_str!("../../../../../research/work-items/RE-012-i11361-capped-perps/vectors.json");
    let cases: Vec<(String, Vec<Value>, String)> = serde_json::from_str(ROWS).unwrap();
    assert_eq!(cases.len(), 101);
    let state = new_state("info-caps");
    let number = |value: &Value| value.as_u64().unwrap();
    for (name, rows, want) in cases {
        let row = rows.last().unwrap();
        let main = row.get("at_cap");
        let full = json!({
            "name": row["name"], "full": "", "deployer": "01".repeat(20), "updater": null, "fee": null, "subs": [],
            "assets": row["assets"], "caps": row.get("caps").unwrap_or(&json!([])),
            "limits": [row.get("total").unwrap_or(&json!(0)), 0, 0],
        });
        let mut slot = slot(rows.len() - 1, &full, state);
        let mut sizes = Default::default();
        if let Some(set) = main {
            slot.metadata = DexMetadata::Main {
                asset_to_recent_oi: Vec::new(),
                override_max_oi_per_second: Vec::new(),
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: list(set).map(number).collect(),
            };
        } else {
            for price in list(&row["prices"]) {
                let lane = |values| OracleLane { values, stamp: [0; 12] };
                let other = lane([u64::MAX; 2]);
                slot.clearinghouse.house.oracle.push([other, lane([number(price), u64::MAX]), other]);
            }
            sizes = list(&row["sizes"]).map(|pair| (number(&pair[0]), number(&pair[1]) as i64)).collect();
        }
        let coins = deployed_dexs::at_open_interest_cap(&slot, &sizes).unwrap();
        assert_eq!(perps_at_open_interest_cap_json(&coins), want, "{name}");
    }
}

/// A row of `RE-012-i11361-deployed-dex-meta`, with the margin table of a new DEX.
fn meta_slot(pdi: usize, row: &Value, state: Hip3State) -> PerpDexSlot<Market> {
    let number = |value: &Value| value.as_u64().unwrap();
    let full = serde_json::json!({
        "name": row["name"], "full": "", "deployer": "01".repeat(20), "updater": null, "fee": null, "subs": [],
        "assets": [], "caps": [], "limits": [0, 0, 0],
    });
    let mut slot = slot(pdi, &full, state);
    if let DexMetadata::Hip3 { ss, .. } = &mut slot.metadata {
        *ss = row["star"].as_bool().unwrap().then(|| vec![0x80]);
    }
    slot.clearinghouse.collateral = number(&row["collateral"]);
    slot.clearinghouse.house.tracked = Some(list(&row["halted"]).map(number).collect());
    slot.clearinghouse.house.metadata.tables = margin_tables::seed(number(&row["collateral"]));
    slot.clearinghouse.house.metadata.assets.records = list(&row["assets"])
        .map(|asset| AssetRecord {
            name: asset[0].as_str().unwrap().into(),
            key: number(&asset[1]) as u32,
            flag: number(&asset[2]) as u8,
            decimals: number(&asset[3]) as u8,
        })
        .collect();
    slot
}

/// The replies of `RE-012-i11361-deployed-dex-settings`: the deployer has set fees and added tables.
#[test]
fn fee_settings_and_added_margin_tables_are_shown_as_node115_does() {
    use serde_json::json;
    const TEXT: &str =
        include_str!("../../../../../research/work-items/RE-012-i11361-deployed-dex-settings/vectors.json");
    let state = new_state("info-settings");
    let number = |value: &Value| value.as_u64().unwrap();
    let vectors: Vec<Value> = serde_json::from_str(TEXT).unwrap();
    for case in &vectors {
        let row = json!({"name": "xyz", "star": false, "collateral": 7, "halted": [], "assets": case["assets"]});
        let mut slot = meta_slot(1, &row, state);
        for table in list(&case["tables"]) {
            let tiers = list(&table[1]).map(|tier| RawMarginTier {
                lower_bound: number(&tier[0]),
                max_leverage: (number(&tier[1]) as u8).try_into().unwrap(),
            });
            let raw = RawMarginTable {
                description: table[0].as_str().unwrap().into(),
                margin_tiers: tiers.collect(),
            };
            margin_tables::insert(&mut slot.clearinghouse.house.metadata.tables, raw, 7).unwrap();
        }
        // The writers of the target ran in this order: with a time everything is new, else only the mode.
        let mut fees: Vec<(u64, DeployerFeeState)> = Vec::new();
        for set in list(&case["fees"]) {
            let (asset, fs) = (10_000 + number(&set[0]), set[1].as_f64().unwrap());
            let gm = [GrowthMode::Enabled, GrowthMode::Disabled, GrowthMode::Blocked][number(&set[2]) as usize];
            let old = fees.iter().position(|(held, _)| *held == asset).map(|at| fees.remove(at).1);
            let time = set[3].as_array().map(|part| Stamp {
                year: number(&part[0]) as i32,
                ordinal: number(&part[1]) as u16,
                secs: number(&part[2]) as u32,
                nanos: number(&part[3]) as u32,
            });
            let fs = if time.is_some() { fs } else { old.map_or(1.0, |old| old.fs) };
            fees.push((asset, DeployerFeeState { fs, gm, lct: time }));
        }
        if let DexMetadata::Hip3 { df, .. } = &mut slot.metadata {
            *df = fee_payload(fees).unwrap();
        }
        assert_eq!(perp_meta_snapshot_json(&deployed_dexs::meta(&slot).unwrap()), case["meta"], "{}", case["case"]);
        for table in list(&case["margin_tables"]) {
            let ours = deployed_dexs::margin_table(&slot, number(&table[0]) as u32);
            assert_eq!(ours.map(|table| table.to_json()).as_deref(), table[1].as_str(), "{table}");
        }
    }
    assert_eq!(vectors.len(), 9);
}

/// Signed `setDeployerFees`, `insertMarginTable` and `setMarginTableIds`, then the replies of the packet's format.
#[test]
fn signed_settings_are_in_the_replies_and_a_restart_keeps_them() {
    use action_wire::user::nested::perp::DeployerFee;
    use serde_json::json;
    let home = Home::new("info-signed-settings");
    let mut node = home.engine();
    // `allPerpMetas` needs an asset of Main.
    node.ledgers.perps.markets.push(crate::perp_ledger::PerpMarket {
        name: "BTC".into(),
        sz_decimals: 2,
        margin_table: 1,
        oracle_px: 10,
        mark_px: 10,
    });
    let fee = DeployerFee { scale: "2.5", growth_mode: false };
    let at = START + 20;
    for (time, bytes) in [
        (START, register("xyz", "xyz:ONE", true)),
        (START + 1, append("xyz:TWO", "8", None)),
        (at, wire(PerpDeploy::SetDeployerFees([("xyz:TWO", fee)].into_iter().collect()))),
        (at + 1, insert_table("xyz", "two tiers", &[(0, 20), (500_000, 10)])),
        (at + 2, wire(PerpDeploy::SetMarginTableIds(vec![("xyz:TWO", 51)]))),
    ] {
        apply(&mut node, OWNER, time, bytes, Applied);
    }
    let changed = chrono::DateTime::from_timestamp_millis(at as i64).unwrap().naive_utc();
    let changed = changed.format("%Y-%m-%dT%H:%M:%S%.f").to_string();
    let table = r#"{"description":"two tiers","marginTiers":[{"lowerBound":"0.0","maxLeverage":20},{"lowerBound":"0.5","maxLeverage":10}]}"#;
    let check = |node: NodeEngine| {
        let shared = Arc::new(RwLock::new(node));
        let (status, reply) = ask(&shared, json!({"type": "meta", "dex": "xyz"}));
        assert_eq!(status, 200, "{reply}");
        let meta: Value = serde_json::from_str(&reply).unwrap();
        let [one, two] = [0, 1].map(|at| &meta["universe"][at]);
        assert_eq!(one["deployerFeeScale"], "1.0");
        assert!(one.get("lastFeeScaleChangeTime").is_none() && one.get("growthMode").is_none(), "{one}");
        assert_eq!(two["deployerFeeScale"], "2.5");
        assert_eq!(two["lastFeeScaleChangeTime"], changed.as_str());
        assert_eq!((&two["marginTableId"], &two["maxLeverage"]), (&json!(51), &json!(20)));
        assert_eq!(meta["marginTables"].as_array().unwrap().len(), 2);
        assert!(reply.contains(&format!("[51,{table}]")), "{reply}");
        let (status, all) = ask(&shared, json!({"type": "allPerpMetas"}));
        assert!(status == 200 && all.ends_with(&format!(",{reply}]")), "{all}");
        let ask_table = |id: u32| ask(&shared, json!({"type": "marginTable", "dex": "xyz", "id": id}));
        assert_eq!(ask_table(51), (200, table.to_owned()));
        assert_eq!(ask_table(52), (500, "null".to_owned()));
        Arc::into_inner(shared).unwrap().into_inner().unwrap()
    };
    let node = check(node);
    check(home.reopen(node));
}

/// The replies of `RE-012-i11361-deployed-dex-meta`.
#[test]
fn meta_and_margin_tables_are_those_of_node115() {
    const TEXT: &str = include_str!("../../../../../research/work-items/RE-012-i11361-deployed-dex-meta/vectors.json");
    let vectors: Value = serde_json::from_str(TEXT).unwrap();
    let state = new_state("info-meta");
    let number = |value: &Value| value.as_u64().unwrap();
    let mut compared = 0;
    for case in list(&vectors["metas"]) {
        for (pdi, row) in list(&case["rows"]).enumerate().skip(1) {
            let slot = meta_slot(pdi, row, state);
            let meta = perp_meta_snapshot_json(&deployed_dexs::meta(&slot).unwrap());
            assert_eq!(meta, case["meta"][row["name"].as_str().unwrap()], "{}", case["case"]);
            compared += 1;
        }
    }
    assert_eq!(compared, 10);
    for state in list(&vectors["states"]).filter(|state| state[2].is_string()) {
        assert_eq!(crate::clearinghouse_state::empty_json(1_738_371_600_500).unwrap(), state[2], "{state}");
    }
    let new = meta_slot(2, &vectors["metas"][0]["rows"][1], state);
    for table in list(&vectors["tables"]) {
        let ours = deployed_dexs::margin_table(&new, number(&table[0]) as u32);
        assert_eq!(ours.map(|table| table.to_json()).as_deref(), table[1].as_str(), "{table}");
    }
}

/// The replies of `RE-012-i11361-live-vote-and-halt-replies` about Main with a halted set.
#[test]
fn halted_markets_of_main_are_delisted_as_by_node115() {
    use serde_json::json;
    const TEXT: &str =
        include_str!("../../../../../research/work-items/RE-012-i11361-live-vote-and-halt-replies/halts.json");
    let vectors: Vec<Value> = serde_json::from_str(TEXT).unwrap();
    let home = Home::new("info-halts");
    let node = Arc::new(RwLock::new(home.engine()));
    let number = |value: &Value| value.as_u64().unwrap();
    for case in &vectors {
        let markets = list(&case["markets"]).map(|row| crate::perp_ledger::PerpMarket {
            name: row[0].as_str().unwrap().into(),
            sz_decimals: number(&row[3]) as u8,
            margin_table: number(&row[1]) as u32,
            oracle_px: 10,
            mark_px: 10,
        });
        let mut perps = crate::perp_ledger::PerpLedger::default();
        perps.markets.extend(markets);
        perps.halted.extend(list(&case["halted"]).map(number));
        node.write().unwrap().ledgers.perps = perps;
        let (meta, all) = (case["meta"].as_str().unwrap(), case["all"].as_str().unwrap());
        assert_eq!(ask(&node, json!({"type": "meta"})), (200, meta.to_owned()), "{}", case["case"]);
        let reply = ask(&node, json!({"type": "allPerpMetas"}));
        if list(&case["dexes"]).next().is_none() {
            assert_eq!(reply, (200, all.to_owned()), "{}", case["case"]);
        } else {
            // Without the created DEX, whose row is compared elsewhere.
            assert_eq!(reply, (200, format!("[{meta}]")), "{}", case["case"]);
            assert!(all.starts_with(&format!("[{meta},")), "{}", case["case"]);
        }
    }
    assert_eq!(vectors.len(), 10);
}

/// The replies of `RE-012-i11361-active-asset-data` about created DEXes: xyz and abc of `CREATED` there.
/// #115 has no reply for a price of 0 and for a table without tiers.
#[test]
fn active_asset_data_is_that_of_node115() {
    use serde_json::json;
    const TEXT: &str = include_str!("../../../../../research/work-items/RE-012-i11361-active-asset-data/vectors.json");
    let vectors: Value = serde_json::from_str(TEXT).unwrap();
    let state = new_state("info-asset-data");
    let mut answered = 0;
    for case in list(&vectors["created"]) {
        let (coin, price) = (case[0].as_str().unwrap(), case[2].as_u64().unwrap());
        let (dex, _) = coin.split_once(':').unwrap();
        let Some(pdi) = ["", "xyz", "abc"].iter().position(|name| *name == dex) else {
            assert_eq!(case[3], 0x156);
            continue;
        };
        let full = json!({
            "name": dex, "full": "", "deployer": "01".repeat(20), "updater": null, "fee": null, "subs": [],
            "assets": [], "caps": [], "limits": [0, 0, 0],
        });
        let mut slot = slot(pdi, &full, state);
        for asset in list(&vectors["rows"][pdi]["assets"]) {
            let number = |at: usize| asset[at].as_u64().unwrap();
            slot.clearinghouse.house.metadata.assets.records.push(AssetRecord {
                name: asset[0].as_str().unwrap().into(),
                key: number(1) as u32,
                flag: number(2) as u8,
                decimals: number(3) as u8,
            });
            let lane = |values| OracleLane { values, stamp: [0; 12] };
            let other = lane([u64::MAX; 2]);
            slot.clearinghouse.house.oracle.push([other, lane([price, u64::MAX]), other]);
        }
        let ours = active_asset_data::created_json(&slot, address(&case[1]).unwrap(), coin).ok();
        assert_eq!(ours.as_deref(), case[3].as_str().filter(|text| *text != "panic"), "{case}");
        answered += usize::from(ours.is_some());
    }
    assert_eq!(answered, 30);
}

fn ask(node: &Arc<RwLock<NodeEngine>>, body: Value) -> (u16, String) {
    let request = info_request::read(Some("application/json"), body.to_string().as_bytes()).unwrap();
    let local = std::net::Ipv4Addr::LOCALHOST.into();
    let (status, _, body) = handle_info_request(&request, local, node, &VaultSummaries::default());
    (status, body)
}

#[test]
fn signed_blocks_change_the_replies_and_a_restart_keeps_them() {
    use serde_json::json;
    let want = vectors().into_iter().find(|case| case["case"] == "signed").unwrap();
    let home = Home::new("info-signed");
    let mut node = home.engine();
    node.ledgers.perps.markets.push(crate::perp_ledger::PerpMarket {
        name: "BTC".into(),
        sz_decimals: 2,
        margin_table: 1,
        oracle_px: 10,
        mark_px: 10,
    });
    node.ledgers.sub_accounts = crate::sub_accounts::SubAccounts::sample();
    let user = "0x0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e";
    // Without a created DEX: Main alone, and an unknown name is refused.
    let node = {
        let shared = Arc::new(RwLock::new(node));
        assert_eq!(ask(&shared, json!({"type": "perpDexs"})), (200, "[null]".into()));
        for kind in ["perpDexLimits", "openOrders", "meta"] {
            let body = json!({"type": kind, "dex": "xyz", "user": user});
            assert_eq!(ask(&shared, body), (500, "null".into()), "{kind}");
        }
        Arc::into_inner(shared).unwrap().into_inner().unwrap()
    };
    let mut node = node;
    let grant = wire(PerpDeploy::SetSubDeployers(SubDeployers {
        dex: "xyz",
        sub_deployers: vec![SubDeployer {
            variant: Permission::Dex(DexPermission::SetOpenInterestCaps),
            user: OTHER,
            allowed: true,
        }],
    }));
    let caps = caps(&[("xyz:AA", Some(1_000_000)), ("xyz:ZZ", Some(3_500_000))]);
    apply(&mut node, OWNER, START, register("xyz", "xyz:ZZ", true), Applied);
    apply(&mut node, OWNER, START + 1, append("xyz:AA", "8", None), Applied);
    apply(&mut node, OTHER, START + 2, register("abc", "abc:BTC", true), Applied);
    apply(&mut node, OWNER, START + 3, grant, Applied);
    apply(&mut node, OTHER, START + 4, caps, Applied);

    let check = |node: NodeEngine| {
        let shared = Arc::new(RwLock::new(node));
        let root = shared.read().unwrap().abci_state_root();
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        assert_eq!(ask(&shared, json!({"type": "perpDexs"})), (200, text(&want["perpDexs"])));
        // `webData2` is about Main also when there are created DEXes (RE-015-i3921-web-data-state-115).
        let (status, reply) = ask(&shared, json!({"type": "webData2", "user": user}));
        let meta = ask(&shared, json!({"type": "meta"})).1;
        assert!(status == 200 && reply.contains(&format!(r#""meta":{meta},"assetCtxs":[],"#)), "{reply}");
        for dex in ["", "xyz", "abc"] {
            let reply = ask(&shared, json!({"type": "perpDexLimits", "dex": dex}));
            assert_eq!(reply, (200, text(&want["perpDexLimits"][dex])), "{dex}");
        }
        // The name is known now, and the DEX has no orders and no annotations.
        for kind in ["openOrders", "frontendOpenOrders"] {
            assert_eq!(ask(&shared, json!({"type": kind, "dex": "xyz", "user": user})), (200, "[]".into()));
        }
        assert_eq!(ask(&shared, json!({"type": "perpAnnotation", "coin": "xyz:AA"})), (200, "null".into()));
        // Main and the two created DEXes have a row each.
        let (status, reply) = ask(&shared, json!({"type": "webData3", "user": user}));
        let dexes = r#""perpDexStates":[{"totalVaultEquity":"0.0"},{"totalVaultEquity":"0.0"},{"totalVaultEquity":"0.0"}]}"#;
        assert!(status == 200 && reply.ends_with(dexes), "{status} {reply}");
        // xyz:ZZ is strictly isolated on table 1, xyz:AA has no cross margin and table 50. All are halted
        // until their deployer resumes them (RE-007-i3920-new-asset-halted).
        let asset = |name: &str, table: u8, mode: &str| {
            format!(
                r#"{{"szDecimals":2,"name":"{name}","maxLeverage":{table},"marginTableId":{table},"onlyIsolated":true,"isDelisted":true,"marginMode":"{mode}","deployerFeeScale":"1.0"}}"#
            )
        };
        let meta = |assets: &[String]| {
            let table = r#"[50,{"description":"","marginTiers":[{"lowerBound":"0.0","maxLeverage":50}]}]"#;
            format!(r#"{{"universe":[{}],"marginTables":[{table}],"collateralToken":0}}"#, assets.join(","))
        };
        let xyz = meta(&[asset("xyz:ZZ", 1, "strictIsolated"), asset("xyz:AA", 50, "noCross")]);
        let abc = meta(&[asset("abc:BTC", 1, "strictIsolated")]);
        assert_eq!(ask(&shared, json!({"type": "meta", "dex": "xyz"})), (200, xyz.clone()));
        assert_eq!(ask(&shared, json!({"type": "meta", "dex": "abc"})), (200, abc.clone()));
        let (status, main) = ask(&shared, json!({"type": "meta"}));
        assert_eq!(status, 200);
        assert_eq!(ask(&shared, json!({"type": "allPerpMetas"})), (200, format!("[{main},{xyz},{abc}]")));
        let table = |id: u8| format!(r#"{{"description":"","marginTiers":[{{"lowerBound":"0.0","maxLeverage":{id}}}]}}"#);
        for id in [7, 50] {
            assert_eq!(ask(&shared, json!({"type": "marginTable", "dex": "xyz", "id": id})), (200, table(id)));
        }
        let status = ask(&shared, json!({"type": "perpDexStatus", "dex": "xyz"}));
        assert_eq!(status, (200, r#"{"totalNetDeposit":"0.0"}"#.into()));
        // No user has an account there, so everyone has the values of the empty one.
        let (status, state) = ask(&shared, json!({"type": "clearinghouseState", "dex": "xyz", "user": user}));
        assert_eq!(status, 200);
        let time = shared.read().unwrap().exchange_time_ms();
        assert_eq!(state, crate::clearinghouse_state::empty_json(time).unwrap());
        let owner = format!("0x{}", "98".repeat(20));
        let (status, rows) = ask(&shared, json!({"type": "subAccounts", "dex": "xyz", "user": owner}));
        assert_eq!(status, 200);
        assert!(rows.contains(&format!(r#""clearinghouseState":{state},"spotState":"#)), "{rows}");
        assert_eq!(ask(&shared, json!({"type": "subAccounts", "dex": "xyz", "user": user})), (200, "null".into()));
        // Two caps, prices and no open interest, as `a new DEX without trades` of the packet.
        for dex in ["xyz", "abc"] {
            assert_eq!(ask(&shared, json!({"type": "perpsAtOpenInterestCap", "dex": dex})), (200, "[]".into()));
        }
        for body in [
            json!({"type": "perpDexLimits", "dex": "XYZ"}),
            json!({"type": "perpsAtOpenInterestCap", "dex": "XYZ"}),
            json!({"type": "perpsAtOpenInterestCap", "dex": "ALL_DEXS"}),
            json!({"type": "openOrders", "dex": "xy", "user": user}),
            json!({"type": "meta", "dex": "xy"}),
            json!({"type": "clearinghouseState", "dex": "xy", "user": user}),
            json!({"type": "subAccounts", "dex": "xy", "user": user}),
            json!({"type": "marginTable", "dex": "xyz", "id": 51}),
            json!({"type": "perpAnnotation", "coin": "xyz:BTC"}),
            json!({"type": "activeAssetData", "coin": "abc:AA", "user": user}),
        ] {
            assert_eq!(ask(&shared, body.clone()), (500, "null".into()), "{body}");
        }
        // The table 50 gives a leverage of 20, and the asset has no cross margin.
        let reply = ask(&shared, json!({"type": "activeAssetData", "coin": "xyz:AA", "user": user}));
        let rest = r#""maxTradeSzs":["0.0","0.0"],"availableToTrade":["0.0","0.0"],"markPx":"8.0"}"#;
        let leverage = r#"{"type":"isolated","value":20,"rawUsd":"0.0"}"#;
        assert_eq!(reply, (200, format!(r#"{{"user":"{user}","coin":"xyz:AA","leverage":{leverage},{rest}"#)));
        assert_eq!(root, shared.read().unwrap().abci_state_root());
        Arc::into_inner(shared).unwrap().into_inner().unwrap()
    };
    let node = check(node);
    check(home.reopen(node));
}

/// Asks each request and compares the text of its reply.
pub(super) fn replies(node: NodeEngine, wants: &[(&str, &str)]) -> NodeEngine {
    let shared = Arc::new(RwLock::new(node));
    for &(body, want) in wants {
        let body: Value = serde_json::from_str(body).unwrap();
        assert_eq!(ask(&shared, body.clone()), (200, want.to_owned()), "{body}");
    }
    Arc::into_inner(shared).unwrap().into_inner().unwrap()
}

pub(super) fn reply(node: NodeEngine, body: &str) -> String {
    let shared = Arc::new(RwLock::new(node));
    let (status, reply) = ask(&shared, serde_json::from_str(body).unwrap());
    assert_eq!(status, 200, "{reply}");
    reply
}
