// SPDX-License-Identifier: MIT

use node115_risk_margin_table_serde::{L1Map, MarginTable, MarginTier, MarginTierSerde};
use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU8;

#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let t = black_box(MarginTierSerde {
        lower_bound: Cell::new(100),
        max_leverage: NonZeroU8::new(20).unwrap(),
        maintenance_deduction: Cell::new(5),
    });
    let tbl = black_box(MarginTable {
        description: String::from("test"),
        tiers: L1Map::Small(VecDeque::from([(
            0u64,
            MarginTier {
                upper_bound: Some(1000),
                maintenance_deduction: 0,
                max_leverage: NonZeroU8::new(50).unwrap(),
            },
        )])),
        collateral_token: 0,
    });

    // MarginTierSerde MessagePack (&mut Vec<u8> and Vec<u8> compound writers)
    let v = black_box(vec![t.clone()]);
    let _ = black_box(rmp_serde::to_vec(&v));
    let _ = black_box(rmp_serde::to_vec_named(&v));
    let mut bmap_tier = BTreeMap::new();
    bmap_tier.insert(1u64, t.clone());
    let _ = black_box(rmp_serde::to_vec(&bmap_tier));
    let _ = black_box(rmp_serde::to_vec_named(&bmap_tier));

    // MarginTable MessagePack (&mut Vec<u8> and Vec<u8>)
    let mut bmap_tbl = BTreeMap::new();
    bmap_tbl.insert(1u64, tbl.clone());
    let vec_tbl = black_box(vec![tbl.clone()]);
    let _ = black_box(rmp_serde::to_vec(&vec_tbl));
    let _ = black_box(rmp_serde::to_vec_named(&vec_tbl));
    let _ = black_box(rmp_serde::to_vec(&bmap_tbl));
    let _ = black_box(rmp_serde::to_vec_named(&bmap_tbl));

    // MarginTable JSON (compact + pretty)
    let _ = black_box(serde_json::to_vec(&vec_tbl));
    let _ = black_box(serde_json::to_vec_pretty(&vec_tbl));
    let _ = black_box(serde_json::to_vec(&bmap_tbl));

    // MarginTable MessagePack U8Deserializer error path
    let bytes = black_box(Vec::<u8>::new());
    let _ = black_box(rmp_serde::from_slice::<Vec<MarginTable>>(&bytes));
    let _ = black_box(rmp_serde::from_slice::<BTreeMap<u64, MarginTable>>(&bytes));
}
