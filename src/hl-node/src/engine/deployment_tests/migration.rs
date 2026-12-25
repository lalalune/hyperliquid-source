//! `migrateDexQuoteToken` through signed blocks, against the runs of
//! `RE-007-i3920-migrate-quote-token`.
use super::oracle::{PERMISSIONS, expand, grant, market, packed};
use super::*;
use crate::perp_deploy::margin_tables;
use crate::quote_tokens::QuoteTokenState;
use action_wire::user::nested::perp::{
    InsertMarginTable, MarginTable, MarginTier, MigrateDexQuoteToken,
};
use dex_registry::registry::funding::FundingSetting;
use exchange::clock::ExchangeTime;

const RECORDS: &str =
    include_str!("../../../../../research/work-items/RE-007-i3920-migrate-quote-token/oracle.tsv");
const NOW: u64 = START + 1_000_000;

fn migrate(dex: &str, new_dex: &str, schema: DexSchema<'_>) -> Vec<u8> {
    wire(PerpDeploy::MigrateDexQuoteToken(MigrateDexQuoteToken {
        dex,
        new_dex,
        schema,
    }))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The row as a record of the packet shows it, without the times.
fn shown(node: &NodeEngine, name: &str) -> String {
    let row = node.deployment().unwrap().dex(name).unwrap();
    let DexMetadata::Hip3 {
        limits: l,
        schema,
        state,
        ss,
        ..
    } = &row.metadata
    else {
        unreachable!()
    };
    let market = &row.clearinghouse;
    let or_none = |address: Option<Address>| address.map_or("-".into(), |a| hex(&a));
    let caps: Vec<_> = schema
        .asset_to_oi_cap
        .iter()
        .map(|(id, cap)| format!("{id}:{cap}"))
        .collect();
    let subs: Vec<_> = schema
        .sub_deployers
        .permissions
        .iter()
        .map(|(action, users)| {
            let users: Vec<_> = users.iter().map(|user| hex(user)).collect();
            format!("{}:{}", *action as u8, users.join("+"))
        })
        .collect();
    let metadata = &market.house.metadata;
    let list = |items: Vec<String>| items.join(" ");
    let records = metadata.assets.records.iter().map(|r| {
        format!(
            "{}/{}/{}/{}",
            String::from_utf8_lossy(&r.name),
            r.key,
            r.flag,
            r.decimals
        )
    });
    let entries = row
        .asset_entries
        .iter()
        .map(|e| format!("{}/{}/{}", e.word_108, e.word_110, e.word_118));
    let lanes = market.house.oracle.iter().map(|lanes| {
        list(
            lanes
                .iter()
                .map(|lane| format!("{}:{}", lane.values[0], lane.values[1]))
                .collect(),
        )
    });
    let tables = margin_tables::rows(&metadata.tables)
        .into_iter()
        .map(|(id, table)| {
            let tiers = table.tiers();
            let tiers: Vec<_> = tiers
                .iter()
                .map(|tier| format!("{}:{}", tier.lower_bound, tier.max_leverage))
                .collect();
            format!("{id}={}={}", table.0.name, tiers.join(","))
        });
    let halted = market.halted().iter().map(|id| (id % 10_000).to_string());
    format!(
        "{} {} | {},{},{},{},{},{} | {},{},{},{},{},{},{} | {},{},{} ss={} | {} | {} | {} | {} | {} | {}",
        row.pdi.0,
        market.collateral,
        l.total_oi_cap2,
        l.oi_sz_cap_per_perp,
        l.max_transfer_ntl2,
        l.max_under_initial_margin_transfer_ntl2,
        l.daily_px_range,
        l.max_n_users_with_positions,
        hex(schema.name.as_bytes()),
        hex(schema.full_name.as_bytes()),
        hex(&schema.deployer),
        or_none(schema.oracle_updater),
        or_none(schema.fee_recipient),
        caps.join(";"),
        subs.join(";"),
        state.n_reserve_deployments_used,
        state.disabled_state as u8,
        u8::from(state.m),
        if ss.is_some() { "some" } else { "-" },
        list(records.collect()),
        list(entries.collect()),
        lanes.collect::<Vec<_>>().join(" , "),
        list(halted.collect()),
        list(tables.collect()),
        market.funding.entries(FundingSetting::Multiplier).len(),
    )
}

/// The same form of a recorded row. The DEX has index 2 there and 1 here.
fn recorded(state: &str) -> String {
    let [
        head,
        meta,
        records,
        entries,
        lanes,
        halted,
        _,
        tables,
        funding,
    ] = state.split(" | ").collect::<Vec<_>>()[..]
    else {
        panic!("{state}")
    };
    let [pdi, collateral, ..] = head.split(' ').collect::<Vec<_>>()[..] else {
        panic!("{head}")
    };
    let pdi = pdi.parse::<u64>().unwrap() - 1;
    let id = |text: &str| (text.parse::<u64>().unwrap() - 10_000).to_string();
    let field = |name: &str| {
        let found = meta
            .split(' ')
            .find_map(|field| field.strip_prefix(name)?.strip_prefix('='));
        found.unwrap_or_else(|| panic!("{name} in {meta}"))
    };
    let state: Vec<_> = field("state").split(',').collect();
    let mut schema: Vec<String> = field("schema").split(',').map(str::to_owned).collect();
    if let Some((asset, cap)) = schema[5].split_once(':') {
        schema[5] = format!("{}:{cap}", id(asset));
    }
    let strip = |lane: &str| lane.split('@').next().unwrap().to_owned();
    let lanes = lanes
        .split(" , ")
        .map(|row| row.split(' ').map(strip).collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join(" , ");
    let entries = entries
        .split(' ')
        .map(|entry| {
            let [price, asset, word] = entry.split('/').collect::<Vec<_>>()[..] else {
                panic!()
            };
            format!("{price}/{}/{word}", id(asset))
        })
        .collect::<Vec<_>>()
        .join(" ");
    let halted = if halted == "-" { "" } else { halted };
    let ss = if field("ss") == "-" { "-" } else { "some" };
    format!(
        "{pdi} {collateral} | {} | {} | {},{},{} ss={ss} | {records} | {entries} | {lanes} | \
         {halted} | {tables} | {funding}",
        field("limits"),
        schema.join(","),
        state[2],
        state[3],
        state[4],
    )
}

fn assert_times(node: &NodeEngine, name: &str, ms: u64) {
    let row = node.deployment().unwrap().dex(name).unwrap();
    let DexMetadata::Hip3 { state, .. } = &row.metadata else {
        unreachable!()
    };
    let words = |ms: u64| -> Vec<u32> {
        let bytes = packed(ms);
        bytes
            .chunks(4)
            .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
            .collect()
    };
    assert_eq!(ExchangeTime::from(state.deploy_time).words()[..], words(ms));
    assert_eq!(
        ExchangeTime::from(state.last_settlement_time).words()[..],
        words(0)
    );
    for lanes in &row.clearinghouse.house.oracle {
        assert_eq!(
            lanes.each_ref().map(|lane| lane.stamp),
            [packed(ms), packed(ms), packed(0)]
        );
    }
}

fn set_up(node: &mut NodeEngine, item: &str, ms: u64) -> bool {
    let (what, rest) = item.split_once(' ').unwrap_or((item, ""));
    let numbers: Vec<u64> = rest
        .split(' ')
        .filter_map(|word| word.parse().ok())
        .collect();
    match what {
        // Its deployer cannot disable such a DEX.
        "live" => return false,
        "table" => {
            let (description, tiers) = rest.split_once(' ').unwrap();
            let tiers = tiers.split(',').map(|tier| {
                let (lower, leverage) = tier.split_once(':').unwrap();
                MarginTier {
                    lower_bound: lower.parse().unwrap(),
                    max_leverage: leverage.parse().unwrap(),
                }
            });
            let margin_table = MarginTable {
                description,
                margin_tiers: tiers.collect(),
            };
            let action = InsertMarginTable {
                dex: "xyz",
                margin_table,
            };
            apply(
                node,
                OWNER,
                ms,
                wire(PerpDeploy::InsertMarginTable(action)),
                Applied,
            );
            return true;
        }
        "grant" => {
            let given = match numbers[..] {
                [21] => &PERMISSIONS[14..],
                [9, 21] => &[PERMISSIONS[0], PERMISSIONS[14]],
                _ => &PERMISSIONS[..14],
            };
            grant(node, ms, given);
            return true;
        }
        "quote" => {
            let status = rest.split(' ').filter(|pair| !pair.is_empty()).map(|pair| {
                let (token, off) = pair.split_once(':').unwrap();
                (token.parse().unwrap(), off.parse().unwrap())
            });
            let state = QuoteTokenState {
                status: status.collect(),
                ..Default::default()
            };
            node.set_quote_tokens(Some(state));
            return true;
        }
        "open-4" | "open" => {
            let inputs = &mut node.ledgers.deployment.as_mut().unwrap().inputs;
            let gate = if what == "open" {
                &mut inputs.other_classes_open
            } else {
                &mut inputs.class_4_open
            };
            *gate = true;
            return true;
        }
        "class" => {
            let inputs = &mut node.ledgers.deployment.as_mut().unwrap().inputs;
            inputs.classes.insert(OWNER, numbers[0] as u8);
            return true;
        }
        // The network of this engine.
        "chain" => return numbers[0] == 2,
        _ => {}
    }
    let row = node
        .ledgers
        .deployment
        .as_mut()
        .unwrap()
        .row_for_test("xyz");
    let DexMetadata::Hip3 {
        limits,
        schema,
        state,
        ..
    } = &mut row.metadata
    else {
        unreachable!()
    };
    let market = &mut row.clearinghouse;
    match what {
        "off" => {
            state.disabled_state = [
                DisabledState::Na,
                DisabledState::UserDisabled,
                DisabledState::ValidatorDisabled,
                DisabledState::M,
            ][numbers[0] as usize];
        }
        "record" => {
            // The engine refuses a record without its table.
            let ident = numbers[1] as u32;
            if ident >= 50 && !market.house.metadata.tables.contains(ident) {
                return false;
            }
            let record = &mut market.house.metadata.assets.records[numbers[0] as usize];
            (record.key, record.flag) = (numbers[1] as u32, numbers[2] as u8);
        }
        "last" => row.asset_entries[numbers[0] as usize].word_108 = numbers[1],
        "lane" => {
            market.house.oracle[numbers[0] as usize][numbers[1] as usize].values =
                [numbers[2], numbers[3]];
        }
        "funding" => market
            .funding
            .insert(FundingSetting::Multiplier, 10_001, 2.0),
        "fee" => schema.fee_recipient = Some([0x0f; 20]),
        "updater" => schema.oracle_updater = Some([0x0a; 20]),
        "caps" => {
            schema
                .asset_to_oi_cap
                .insert(numbers[0] - 10_000, 5_000_000);
        }
        "used" => state.n_reserve_deployments_used = numbers[0],
        "m" => state.m = numbers[0] == 1,
        // This exchange has four tokens.
        "coll" if numbers[0] < 4 => market.collateral = numbers[0],
        "range" => limits.daily_px_range = numbers[0].try_into().unwrap(),
        _ => return false,
    }
    true
}

#[test]
fn signed_migrations_give_the_dexes_of_the_target() {
    let (mut applied, mut refused, mut mixed, mut left_out) = (0, 0, 0, 0);
    'records: for (at, line) in RECORDS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .enumerate()
    {
        let [label, setup, actions, before, results] = line.split('\t').collect::<Vec<_>>()[..]
        else {
            panic!("{line}")
        };
        let home = Home::new(&format!("migrate-{at}"));
        let mut node = market(&home, 7);
        let token = node.ledgers.spot.tokens[1].clone();
        node.ledgers.spot.tokens.push(token);
        let deployment = node.ledgers.deployment.as_mut().unwrap();
        deployment
            .spot_market
            .as_mut()
            .unwrap()
            .pairs
            .tokens
            .push(Default::default());
        // Raw 1 made the DEX of the packet; its records have the other isolated mode.
        let row = node
            .ledgers
            .deployment
            .as_mut()
            .unwrap()
            .row_for_test("xyz");
        for record in &mut row.clearinghouse.house.metadata.assets.records {
            record.flag = 1;
        }
        for (i, item) in setup.split(", ").enumerate() {
            if !set_up(&mut node, item, START + 10 + 10 * i as u64) {
                left_out += 1;
                continue 'records;
            }
        }
        // Names, limits and grants that the DEX of the packet has from the start.
        let own = |text: &str| {
            text.replace("4578616d706c6520444558", &hex(b"Test market"))
                .replace("1000,2000,3000,4000,", "11,12,13,14,")
                .replace(",5000 schema", ",16 schema")
                .replace(&"10".repeat(20), &hex(&OTHER))
        };
        if !setup.contains("grant") {
            assert_eq!(shown(&node, "xyz"), recorded(&own(before)), "{label}");
        }
        for (i, (action, result)) in actions.split(" ;; ").zip(results.split(" ;; ")).enumerate() {
            let (caller, rest) = action.split_once(' ').unwrap();
            let (dex, rest) = rest.split_once(" > ").unwrap();
            let (new_dex, rest) = rest.split_once(' ').unwrap();
            let (full_name, rest) = rest[1..].split_once("\" ").unwrap();
            let [token, updater, star] = rest.split(' ').collect::<Vec<_>>()[..] else {
                panic!("{action}")
            };
            let name = |text: &str| expand(text.trim_matches('"'));
            let (dex, new_dex, full_name) = (name(dex), name(new_dex), name(full_name));
            let schema = DexSchema {
                full_name: &full_name,
                collateral_token: token.parse().unwrap(),
                oracle_updater: (updater != "-").then_some([0x0b; 20]),
                is_star: star == "1",
            };
            let bytes = migrate(&dex, &new_dex, schema);
            let user = if caller == "owner" { OWNER } else { OTHER };
            let ms = NOW + i as u64;
            let count = node.deployment().unwrap().hip3_dexes().count();
            let states = result.split(" ~ ").collect::<Vec<_>>();
            // The selection of raw 16 (0x2948084) has the Star flags of both DEXes. The
            // check before the dispatcher refuses two different ones.
            if caller == "owner" && dex == "xyz" && (star == "1") != setup.contains("star") {
                let before = shown(&node, "xyz");
                apply(&mut node, user, ms, bytes, Rejected(0x19f));
                assert_eq!(shown(&node, "xyz"), before, "{label}");
                mixed += 1;
                continue;
            }
            let Some(tag) = states[0].split(' ').next().unwrap().strip_prefix("0x") else {
                apply(&mut node, user, ms, bytes, Applied);
                assert_eq!(shown(&node, "xyz"), recorded(&own(states[1])), "{label}");
                assert_eq!(shown(&node, &new_dex), recorded(&own(states[2])), "{label}");
                assert_times(&node, &new_dex, ms);
                assert_eq!(node.deployment().unwrap().hip3_dexes().count(), count + 1);
                applied += 1;
                continue;
            };
            let before = shown(&node, "xyz");
            let mut tag = u16::from_str_radix(tag, 16).unwrap();
            // The gate before the dispatcher (0x29467e0) refuses these signers, except class 2.
            if tag == 0x180 && caller == "owner" && !setup.contains("class 2") {
                tag = 0x185;
            }
            apply(&mut node, user, ms, bytes, Rejected(tag));
            assert_eq!(shown(&node, "xyz"), before, "{label}");
            assert_eq!(node.deployment().unwrap().hip3_dexes().count(), count);
            refused += 1;
        }
    }
    assert_eq!((applied, refused, mixed, left_out), (36, 70, 3, 25));
}

#[test]
fn a_migrated_dex_trades_on_after_a_restart() {
    let home = Home::new("migrate-restart");
    let mut node = market(&home, 7);
    let schema = DexSchema {
        full_name: "Second",
        collateral_token: 1,
        oracle_updater: None,
        is_star: false,
    };
    assert!(set_up(&mut node, "quote 0:1 1:0", 0));
    apply(
        &mut node,
        OWNER,
        START + 10,
        migrate("xyz", "new", schema),
        Rejected(0xf0),
    );
    apply(&mut node, OWNER, START + 11, disable("xyz"), Applied);
    apply(
        &mut node,
        OWNER,
        START + 12,
        migrate("xyz", "new", schema),
        Applied,
    );
    let mut node = home.reopen(node);
    apply(
        &mut node,
        OWNER,
        START + 13,
        halt("xyz:B", false),
        Rejected(0x178),
    );
    apply(&mut node, OWNER, START + 14, halt("new:B", false), Applied);
    // The new DEX cannot move on.
    apply(&mut node, OWNER, START + 15, disable("new"), Rejected(0xf0));
    apply(&mut node, OWNER, START + 16, halt("new:B", true), Applied);
    apply(&mut node, OWNER, START + 17, disable("new"), Applied);
    apply(
        &mut node,
        OWNER,
        START + 18,
        migrate("new", "two", schema),
        Rejected(0x156),
    );
    home.reopen(node);
}
