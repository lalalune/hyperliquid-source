//! Linux #115 sign-change cleanup on wrapped and tree-backed order maps.
use exchange::{
    assets::{PerpAsset, Px, Side, Sz},
    orderbook::{tif_name_codec::Tif, InsertOrderRequest, Tpsl, TriggerCondition},
    perp_match_entry::OpenOrderState,
    perp_stored_status::{PerpTriggerRule, Retracement},
    perp_trigger_cleanup::PerpStoredOrder,
};
use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace().map(|s| s.parse::<i128>().unwrap());
        let mut next = || input.next().unwrap();
        let asset = PerpAsset(next() as u64);
        let preset = next();
        let tree = next() != 0;
        let mut open = OpenOrderState::default();
        let mut sizes = BTreeMap::new();
        for _ in 0..next() {
            let i = next() as u8;
            let mut user = [0u8; 20];
            user[0] = i / 10;
            user[19] = i % 10;
            sizes.insert(user, next() as i64);
            open.counts.insert(user, next() as u64);
            let orders = open.perp_stored.entry((asset, user)).or_default();
            let mut links = vec![];
            for _ in 0..next() {
                let oid = next() as u64;
                let tag = next();
                let side = Side::from_raw_byte(next() as u8);
                let reduce_only = next() != 0;
                let parent = next() as u64;
                let peer = next() as u64;
                let order = InsertOrderRequest {
                    user,
                    oid,
                    side,
                    limit_px: Px(1),
                    sz: Sz(5),
                    tif: Tif::Gtc,
                    reduce_only,
                    timestamp: 0,
                    cloid: None,
                };
                if parent != 0 {
                    links.push((parent, oid));
                }
                orders.insert(
                    oid,
                    PerpStoredOrder {
                        order,
                        rule: if tag == 2 {
                            PerpTriggerRule::Fixed {
                                unspecified: false,
                                condition: TriggerCondition {
                                    is_market: false,
                                    trigger_px: Px(2),
                                    tpsl: Tpsl::Sl,
                                },
                            }
                        } else {
                            PerpTriggerRule::Trailing {
                                activation: Px(0),
                                retracement: Retracement::Price(Px(1)),
                                best: Px(0),
                                description: exchange::orderbook::OrderDescription::StopLimit,
                            }
                        },
                        parent_oid: (parent != 0).then_some(parent),
                        peer_oid: (peer != 0).then_some(peer),
                        child_oids: vec![],
                    },
                );
            }
            for (parent, child) in links {
                orders.get_mut(&parent).unwrap().child_oids.push(child);
            }
        }
        assert!(input.next().is_none());
        let removed = open
            .reconcile_stored_orders(
                asset,
                &sizes.keys().copied().collect(),
                (preset >= 0).then_some(preset as u64),
                |user| sizes[&user],
            )
            .unwrap();
        let mut out = vec![removed.len() as u64];
        for row in removed {
            let user = row.removed.order.user;
            out.extend([
                u64::from(10 * user[0] + user[19]),
                row.removed.order.oid,
                u64::from(row.code),
            ]);
        }
        if !tree {
            for &user in sizes.keys() {
                let orders = open.perp_stored.entry((asset, user)).or_default();
                out.extend([open.counts[&user], orders.len() as u64]);
                for (&oid, row) in orders.iter() {
                    out.extend([oid, row.parent_oid.unwrap_or(0), row.peer_oid.unwrap_or(0)]);
                }
            }
        }
        println!(
            "{}",
            out.into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
}
