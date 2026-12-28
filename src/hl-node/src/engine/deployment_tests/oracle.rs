//! `setOracle` through signed blocks, against the runs of
//! `RE-007-i3920-set-oracle`, and the daily roll of the prices.
use super::*;
use crate::perp_ledger::exchange_time;
use action_wire::user::nested::PricePair;

const RECORDS: &str =
    include_str!("../../../../../research/work-items/RE-007-i3920-set-oracle/oracle.tsv");
const T0: &str = "2026/100/40.000000005";
/// In the first second after midnight nothing but the DEX is made.
const AT: u64 = START + 1_000_000;

const FULL: [(&str, &str); 4] = [
    ("xyz:TEST", "10.5"),
    ("xyz:B", "2.25"),
    ("xyz:C", "0.031"),
    ("xyz:D", "64000"),
];
type Pairs = Vec<(String, String)>;
/// Price and daily price of the oracle, mark and external lane of each asset.
type Lanes = Vec<[(u64, u64); 3]>;

/// `setOracle` first and `migrateDexQuoteToken` last.
pub(super) const PERMISSIONS: [DexPermission; 15] = {
    use DexPermission::*;
    [
        SetOracle,
        RegisterAsset,
        InsertMarginTable,
        SetFeeRecipient,
        HaltTrading,
        SetMarginTableIds,
        SetOpenInterestCaps,
        SetFundingMultipliers,
        SetMarginModes,
        SetDeployerFees,
        SetFundingInterestRates,
        DisableDex,
        SetPerpAnnotation,
        SetFundingClamps,
        MigrateDexQuoteToken,
    ]
};

pub(super) fn expand(text: &str) -> String {
    let Some((head, count)) = text.split_once('*') else {
        return text.into();
    };
    let (head, last) = head.split_at(head.len() - 1);
    head.to_owned() + &last.repeat(count.parse().unwrap())
}

fn pairs(list: &str) -> Pairs {
    if let Some(n) = list.strip_suffix(" entries") {
        return (0..n.parse().unwrap())
            .map(|i| (format!("xyz:{i:05}"), "1".into()))
            .collect();
    }
    let items = list.split(' ').filter(|item| *item != "-");
    let entry = |item: &str| {
        let (coin, text) = item.split_once('=').unwrap();
        let coin = if coin.contains(':') {
            coin.into()
        } else {
            format!("xyz:{coin}")
        };
        (expand(&coin), expand(text))
    };
    items.map(entry).collect()
}

fn set(dex: &str, oracle: &Pairs, marks: &[Pairs], external: &Pairs) -> Vec<u8> {
    fn borrow(pairs: &Pairs) -> Vec<PricePair<'_>> {
        pairs
            .iter()
            .map(|(coin, text)| PricePair(coin, text))
            .collect()
    }
    wire(PerpDeploy::SetOracle(OracleUpdate {
        dex,
        oracle_pxs: borrow(oracle),
        mark_pxs: marks.iter().map(borrow).collect(),
        external_perp_pxs: borrow(external),
    }))
}

/// The DEX of the packet: four assets with their size decimals.
pub(super) fn market(home: &Home, range: u64) -> NodeEngine {
    let mut node = home.engine();
    let (_, spot, ..) = spot_deployment::sample(OWNER);
    let limits = Hip3Limits {
        daily_px_range: range.try_into().unwrap(),
        ..inputs().limits
    };
    node.set_deployment(Some(Deployment::new(
        DeployInputs { limits, ..inputs() },
        Some(spot),
    )));
    for (i, ((coin, oracle_px), sz_decimals)) in FULL.into_iter().zip([2, 1, 0, 5]).enumerate() {
        let schema = DexSchema {
            full_name: "Test market",
            collateral_token: 0,
            oracle_updater: None,
            is_star: false,
        };
        let asset = wire(PerpDeploy::RegisterAsset(RegisterAsset {
            max_gas: None,
            asset_request: AssetRequest {
                coin,
                sz_decimals,
                oracle_px,
                margin_table_id: 1,
                only_isolated: true,
            },
            dex: "xyz",
            schema: (i == 0).then_some(schema),
        }));
        open_auction(&mut node);
        apply(&mut node, OWNER, START + 1 + i as u64, asset, Applied);
    }
    node
}

pub(super) fn grant(node: &mut NodeEngine, ms: u64, permissions: &[DexPermission]) {
    let sub_deployers = permissions
        .iter()
        .map(|&p| SubDeployer {
            variant: Permission::Dex(p),
            user: OTHER,
            allowed: true,
        })
        .collect();
    let action = wire(PerpDeploy::SetSubDeployers(SubDeployers {
        dex: "xyz",
        sub_deployers,
    }));
    apply(node, OWNER, ms, action, Applied);
}

fn lanes(node: &NodeEngine) -> Lanes {
    let house = &node
        .deployment()
        .unwrap()
        .dex("xyz")
        .unwrap()
        .clearinghouse
        .house;
    let pair = |lane: &dex_registry::registry::oracle::OracleLane| (lane.values[0], lane.values[1]);
    house
        .oracle
        .iter()
        .map(|row| row.each_ref().map(pair))
        .collect()
}

fn stamps(node: &NodeEngine) -> Vec<[u8; 12]> {
    let house = &node
        .deployment()
        .unwrap()
        .dex("xyz")
        .unwrap()
        .clearinghouse
        .house;
    house
        .oracle
        .iter()
        .flatten()
        .map(|lane| lane.stamp)
        .collect()
}

/// All that an update could change.
fn market_state(node: &NodeEngine) -> (Vec<u8>, Lanes, Vec<[u8; 12]>, [u32; 3]) {
    let updated = node
        .deployment()
        .unwrap()
        .dex("xyz")
        .unwrap()
        .clearinghouse
        .oracle_time;
    (
        metadata(node, "xyz"),
        lanes(node),
        stamps(node),
        updated.words(),
    )
}

pub(super) fn packed(ms: u64) -> [u8; 12] {
    let words = exchange_time(ms).unwrap().words();
    std::array::from_fn(|i| words[i / 4].to_le_bytes()[i % 4])
}

/// The lanes of a record, and which of them carry the time `when`.
fn recorded(state: &str, when: &str) -> (Lanes, Vec<bool>) {
    let mut written = Vec::new();
    let mut lane = |text: &str| {
        let (prices, time) = text.split_once('@').unwrap();
        let (price, daily) = prices.split_once(':').unwrap();
        written.push(time == when);
        (price.parse().unwrap(), daily.parse().unwrap())
    };
    let rows = state.split(" | ").next().unwrap().split(" , ");
    let lanes = rows
        .map(|row| {
            row.split(' ')
                .map(&mut lane)
                .collect::<Vec<_>>()
                .try_into()
                .unwrap()
        })
        .collect();
    (lanes, written)
}

/// Milliseconds from the first time of the packet, on the same day.
fn after(when: &str) -> Option<u64> {
    let nanos = |time: &str| -> i64 {
        time.strip_prefix("2026/100/")
            .map_or(-1, |t| t.replace('.', "").parse().unwrap())
    };
    u64::try_from(nanos(when) - nanos(T0))
        .ok()
        .map(|nanos| nanos / 1_000_000)
}

#[test]
fn signed_oracle_updates_give_the_results_of_the_target() {
    let (mut applied, mut refused, mut left_out) = (0, 0, 0);
    'records: for (at, line) in RECORDS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .enumerate()
    {
        let [label, setup, caller, actions, _, before, results] =
            line.split('\t').collect::<Vec<_>>()[..]
        else {
            panic!("{line}")
        };
        // Words that no action of this node sets, coins of Main, which this
        // node has no market for, and times that do not follow the first.
        let set_up = |item: &str| {
            ["-", "state 1"].contains(&item)
                || item.starts_with("live")
                || item.starts_with("grant")
                || (item.starts_with("range") && item != "range 0")
        };
        let actions: Vec<&str> = actions.split(" ;; ").collect();
        if !setup.split(", ").all(set_up)
            || setup.contains("live TEST B C D, state 1")
            || actions.iter().any(|action| action.contains(" /"))
            || actions
                .iter()
                .any(|action| after(action.split(' ').next().unwrap()).is_none())
        {
            left_out += 1;
            continue 'records;
        }
        let range = setup
            .split(", ")
            .find_map(|item| item.strip_prefix("range "));
        let home = Home::new(&format!("oracle-{at}"));
        let mut node = market(&home, range.map_or(7, |n| n.parse().unwrap()));
        let mut ms = START + 10;
        for item in setup.split(", ") {
            match item.split_once(' ') {
                Some(("live", coins)) => {
                    for coin in coins.split(' ') {
                        apply(
                            &mut node,
                            OWNER,
                            ms,
                            halt(&format!("xyz:{coin}"), false),
                            Applied,
                        );
                        ms += 1;
                    }
                }
                Some(("grant", "9")) => grant(&mut node, ms, &PERMISSIONS[..1]),
                Some(("grant", _)) => grant(&mut node, ms, &PERMISSIONS[1..]),
                Some(("state", _)) => apply(&mut node, OWNER, ms, disable("xyz"), Applied),
                _ => {}
            }
        }
        let user = if caller == "owner" { OWNER } else { OTHER };
        assert_eq!(lanes(&node), recorded(before, "").0, "{label}");
        for (action, result) in actions.iter().zip(results.split(" ;; ")) {
            let [when, oracle, marks, external] = action.split(" ~ ").collect::<Vec<_>>()[..]
            else {
                panic!("{action}")
            };
            let (when, name) = when.split_once(' ').unwrap();
            let name = expand(name.trim_matches('"'));
            let marks = match (marks, marks.strip_suffix(" lists")) {
                ("none", _) => Vec::new(),
                (_, Some(n)) => vec![Pairs::new(); n.parse().unwrap()],
                _ => marks.split(" & ").map(pairs).collect(),
            };
            let bytes = set(&name, &pairs(oracle), &marks, &pairs(external));
            let [status, _, state] = result.split(" ~ ").collect::<Vec<_>>()[..] else {
                panic!("{result}")
            };
            let (old, old_stamps) = (market_state(&node), stamps(&node));
            let mut ms = AT + after(when).unwrap();
            if ms <= node.ledgers.replay.time_ms() {
                ms = node.ledgers.replay.time_ms() + 1;
            }
            let Some(tag) = status.split(' ').next().unwrap().strip_prefix("0x") else {
                apply(&mut node, user, ms, bytes, Applied);
                applied += 1;
                let (want, written) = recorded(state, when);
                assert_eq!(lanes(&node), want, "{label}: {action}");
                for ((new, old), written) in stamps(&node).iter().zip(&old_stamps).zip(written) {
                    assert_eq!(
                        *new,
                        if written { packed(ms) } else { *old },
                        "{label}: {action}"
                    );
                }
                continue;
            };
            let tag = u16::from_str_radix(tag, 16).unwrap();
            apply(&mut node, user, ms, bytes, Rejected(tag));
            assert_eq!(market_state(&node), old, "{label}: {action}");
            refused += 1;
        }
    }
    assert_eq!((applied, refused, left_out), (167, 72, 50));
}

#[test]
fn new_prices_and_the_daily_roll_survive_a_restart() {
    let home = Home::new("oracle-roll");
    let mut node = market(&home, 2);
    node.ledgers.begin_block = node115_base::bucket_guard::BucketGuard::new(1);
    let full: Pairs = FULL.map(|(coin, text)| (coin.into(), text.into())).into();
    let with = |price: &str| {
        let mut pairs = full.clone();
        pairs[1].1 = price.into();
        pairs
    };
    for (i, (coin, _)) in FULL.into_iter().enumerate() {
        apply(
            &mut node,
            OWNER,
            START + 10 + i as u64,
            halt(coin, false),
            Applied,
        );
    }
    apply(
        &mut node,
        OWNER,
        AT,
        set("xyz", &with("4"), &[], &full),
        Applied,
    );
    assert_eq!(
        lanes(&node)[1],
        [(400_000, 225_000), (225_000, 225_000), (225_000, 225_000)]
    );
    let mut node = home.reopen(node);
    // The read precompiles give the mark and the oracle price of `xyz:B` (RE-011-i3918-node-state-reads).
    for (suffix, price) in [(0x0806, 225_000), (0x0807, 400_000)] {
        let reads = crate::engine::read_precompiles::ReadPrecompiles::new(&node);
        let [asset, price] = [10_001, price].map(|word| evm::U256::from_u64(word).to_be_bytes());
        let reply = evm::dispatch_read_precompile(suffix, &asset, 3_112, &reads);
        assert_eq!(reply, evm::ReadPrecompileOutput::Ok { gas_used: 3_112, bytes: price.into() });
    }
    // The time of the last update is part of the checkpoint.
    let again = set("xyz", &with("4.1"), &[], &full);
    apply(&mut node, OWNER, AT + 2_499, again.clone(), Rejected(0x7c));
    apply(&mut node, OWNER, AT + 2_500, again, Applied);
    // More than twice the daily price is left out, until the price of the
    // evening is the daily price.
    let high = set("xyz", &with("8"), &[], &full);
    apply(&mut node, OWNER, AT + 5_000, high.clone(), Applied);
    assert_eq!(lanes(&node)[1][0], (410_000, 225_000));
    let day = START + 86_400_000;
    apply(&mut node, OWNER, day - 1, halt("xyz:B", false), Applied);
    assert_eq!(lanes(&node)[1][0], (410_000, 225_000));
    apply(&mut node, OWNER, day, high, Applied);
    assert_eq!(
        lanes(&node)[1],
        [(800_000, 410_000), (225_000, 225_000), (225_000, 225_000)]
    );
    let node = home.reopen(node);

    // Prices and times that #115 cannot hold are refused in the checkpoint.
    let ledger = node.ledgers.encode();
    let stamp = packed(day);
    let count = ledger.windows(12).filter(|bytes| *bytes == stamp).count();
    assert!(count >= 12, "{count} times");
    let at = ledger.windows(12).position(|bytes| bytes == stamp).unwrap();
    let mut bytes = ledger.clone();
    bytes[at + 8..at + 12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(Ledgers::decode(CHAIN, &bytes).is_err());
    assert!(Ledgers::decode(CHAIN, &ledger).is_ok());
}
