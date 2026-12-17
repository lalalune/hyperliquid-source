//! Exchange-backed arm 14 replay. Inputs are synthetic account and approval maps.
use exchange::{
    action_dispatch::{
        aliases::{hash_address, AliasRow, AliasTable},
        checks::Market,
        order_batch::Batch,
    },
    action_wire::user::orders::{Builder, BuilderShare, Grouping},
    assets::{Pdi, PerpAsset, PerpAssetMeta, PerpMeta},
    builder_fees::OrderAccounts,
    clock::ExchangeTime,
    dex_registry::schema::DexMetadata,
    orchestrator::{Exchange, PerpDexClearinghouse},
    trading::{OrderContext, OrderRisk},
    Address,
};
use std::{
    collections::BTreeSet,
    io::{self, BufRead},
};

const CHILD: Address = [0x23; 20];
const OWNER: Address = [0x57; 20];
const BUILDER: Address = [0x91; 20];

fn address(s: &str) -> Address {
    assert_eq!(s.len(), 40);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

fn key(n: u8) -> Address {
    let mut b = BUILDER;
    b[19] = n;
    b
}

fn keys(s: &str) -> BTreeSet<Address> {
    if s == "-" {
        return BTreeSet::new();
    }
    s.as_bytes()
        .chunks_exact(40)
        .map(|k| address(std::str::from_utf8(k).unwrap()))
        .collect()
}

fn main() {
    let mut exchange = Exchange::new();
    let dex = PerpDexClearinghouse {
        perp_meta: PerpMeta::new(
            Pdi(0),
            vec![PerpAssetMeta {
                name: "a".into(),
                sz_decimals: 2,
                max_leverage: 0,
            }],
        ),
        oracle_prices: vec![10_000],
        ..Default::default()
    };
    exchange
        .dex_registry
        .register_main(
            DexMetadata::Main {
                asset_to_recent_oi: vec![],
                override_max_oi_per_second: vec![],
                reset_recent_oi_bucket_guard: Default::default(),
                assets_at_open_interest_cap: Default::default(),
            },
            dex,
        )
        .unwrap();
    let now = ExchangeTime::from_words([0x7fff_d6de, 0, 5]).unwrap();
    let risk = OrderRisk {
        account_gate: None,
        first_tier_leverage: None,
    };
    let context = OrderContext {
        user: CHILD,
        markets: [(PerpAsset(0), risk)].into(),
        now,
        band: 0.25,
        account_mode: 0,
        activation_time: now,
        activation_counter: 0,
        counter: 0,
        base_counter: 0,
    };
    for s in io::stdin().lock().lines() {
        let s = s.unwrap();
        let mut fields = s.split_whitespace();
        let fee = fields.next().unwrap().parse().unwrap();
        let approved = fields.next().unwrap().parse::<i128>().unwrap();
        let alias = fields.next().unwrap().parse::<u8>().unwrap();
        let _layout = fields.next().unwrap();
        let grouping = match fields.next().unwrap() {
            "0" => Grouping::Na,
            "1" => Grouping::NormalTpsl,
            "2" => Grouping::PositionTpsl,
            "3" => Grouping::P(0),
            _ => unreachable!(),
        };
        let invalid = fields.next().unwrap() == "1";
        let perps = [keys(fields.next().unwrap()), keys(fields.next().unwrap())];
        let spot = keys(fields.next().unwrap());
        let shares = fields
            .map(|item| {
                let (who, v) = item.split_once(':').unwrap();
                BuilderShare {
                    builder: address(who),
                    share: v.parse().unwrap(),
                }
            })
            .collect();
        let mut input = [0; 56];
        input[0] = 2;
        input[9] = 2;
        input[16..24].copy_from_slice(&(100_000_000_u64 + u64::from(invalid)).to_le_bytes());
        input[24..32].copy_from_slice(&1_000_000_u64.to_le_bytes());
        input[53] = 1;
        let batch = Batch {
            rows: vec![input],
            first_market: Market::Perp(0),
            grouping,
            builder: Some(Builder {
                builder: BUILDER,
                fee,
                shares,
            }),
        };
        exchange.builder_approvals.clear();
        if approved != -2 {
            let user = if matches!(alias, 1 | 4) { OWNER } else { CHILD };
            let record = exchange.builder_approvals.entry(user).or_default();
            if approved != -3 {
                record.insert(key(3), 255);
                record.insert(key(250), 255);
            }
            if let Ok(v) = u64::try_from(approved) {
                record.insert(BUILDER, v);
            }
        }
        let mut entries = Vec::new();
        if alias != 0 {
            entries.push(if matches!(alias, 2 | 5) {
                key(8)
            } else {
                CHILD
            });
        }
        if alias >= 4 {
            entries.extend([key(9), key(10)]);
        }
        let mut controls = [255; 32];
        let mut buckets = [usize::MAX; 16];
        let mut rows = Vec::new();
        for (i, k) in entries.iter().enumerate() {
            let hash = hash_address(3, 5, k);
            let mut slot = hash as usize & 15;
            while controls[slot] != 255 {
                slot = (slot + 1) & 15;
            }
            buckets[slot] = i;
            controls[slot] = (hash >> 57) as u8;
            controls[slot + 16] = controls[slot];
            rows.push(AliasRow {
                hash,
                key: *k,
                target: if i == 0 { OWNER } else { [0; 20] },
            });
        }
        let aliases = AliasTable {
            rows: &rows,
            controls: &controls,
            buckets: &buckets,
            seeds: [3, 5],
        };
        let accounts = OrderAccounts {
            aliases: &aliases,
            perp_users: &perps,
            spot_users: &spot,
        };
        let result = exchange.prepare_perp_orders(&batch, &context, &accounts, |_, _, _| {
            panic!("zero priority")
        });
        match result {
            Ok(rows) => {
                assert_eq!(rows.len(), 1);
                println!("418");
            }
            Err(e) => println!("{}", e.status().unwrap()),
        }
    }
}
