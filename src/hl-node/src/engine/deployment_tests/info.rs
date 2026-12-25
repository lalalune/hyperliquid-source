//! The `/info` replies about created DEXes, compared with the replies interpreted from #115.
use super::*;
use crate::http_server::{VaultSummaries, deployed_dexs, handle_info_request};
use crate::info_request;
use crate::perp_deploy::Market;
use dex_registry::registry::{
    PerpDexSlot,
    asset::{AssetMetadata, AssetRecord},
    oracle::Clearinghouse,
    tables::{IndexedMetadata, MarginTables},
};
use dex_registry::schema::{Hip3Schema, Hip3State};
use dex_registry::sub_deployers::Hip3DeployAction;
use info_api::response::extended::{perp_dex_limits_json, perp_dexs_json};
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
                    tables: MarginTables::Flat(Default::default()),
                },
                oracle: Vec::new(),
                tracked: None,
                overrides: None,
            },
            halted: Default::default(),
            funding: Default::default(),
        },
    }
}

#[test]
fn rows_are_written_as_node115_writes_them() {
    let home = Home::new("info-rows");
    let mut node = home.engine();
    apply(&mut node, OWNER, START, register("xyz", "xyz:NEW", true), Applied);
    let DexMetadata::Hip3 { state, .. } = node.deployment().unwrap().dex("xyz").unwrap().metadata else {
        unreachable!()
    };
    let mut compared = 0;
    for case in vectors() {
        // This engine refuses the actions that fill the funding maps.
        if list(&case["rows"]).any(|row| !row.is_null() && !row["funding"].as_array().unwrap().is_empty()) {
            continue;
        }
        let slots: Vec<_> =
            list(&case["rows"]).enumerate().skip(1).map(|(pdi, row)| slot(pdi, row, state)).collect();
        assert_eq!(perp_dexs_json(&deployed_dexs::rows(slots.iter())), case["perpDexs"], "{}", case["case"]);
        for (slot, row) in slots.iter().zip(list(&case["rows"]).skip(1)) {
            let want = &case["perpDexLimits"][row["name"].as_str().unwrap()];
            assert_eq!(perp_dex_limits_json(deployed_dexs::limits(slot).as_ref()), *want, "{}", case["case"]);
        }
        compared += 1;
    }
    assert_eq!(compared, 9);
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
        for dex in ["", "xyz", "abc"] {
            let reply = ask(&shared, json!({"type": "perpDexLimits", "dex": dex}));
            assert_eq!(reply, (200, text(&want["perpDexLimits"][dex])), "{dex}");
        }
        // The name is known now, and the DEX has no orders and no annotations.
        for kind in ["openOrders", "frontendOpenOrders"] {
            assert_eq!(ask(&shared, json!({"type": kind, "dex": "xyz", "user": user})), (200, "[]".into()));
        }
        assert_eq!(ask(&shared, json!({"type": "perpAnnotation", "coin": "xyz:AA"})), (200, "null".into()));
        for body in [
            json!({"type": "perpDexLimits", "dex": "XYZ"}),
            json!({"type": "openOrders", "dex": "xy", "user": user}),
            json!({"type": "perpAnnotation", "coin": "xyz:BTC"}),
            json!({"type": "activeAssetData", "coin": "abc:AA", "user": user}),
        ] {
            assert_eq!(ask(&shared, body.clone()), (500, "null".into()), "{body}");
        }
        // Not answered: neither the `null` of #115 for an unknown name nor a reply about Main.
        for body in [
            json!({"type": "meta", "dex": "xyz"}),
            json!({"type": "clearinghouseState", "dex": "xyz", "user": user}),
            json!({"type": "subAccounts", "dex": "xyz", "user": user}),
            json!({"type": "perpDexStatus", "dex": "xyz"}),
            json!({"type": "perpsAtOpenInterestCap", "dex": "xyz"}),
            json!({"type": "marginTable", "dex": "xyz", "id": 60}),
            json!({"type": "activeAssetData", "coin": "xyz:AA", "user": user}),
            json!({"type": "allPerpMetas"}),
        ] {
            let (status, reply) = ask(&shared, body.clone());
            assert_eq!(status, 500, "{body}");
            assert!(reply.ends_with("only the main DEX is answered\"}"), "{body}: {reply}");
        }
        assert_eq!(root, shared.read().unwrap().abci_state_root());
        Arc::into_inner(shared).unwrap().into_inner().unwrap()
    };
    let node = check(node);
    check(home.reopen(node));
}
