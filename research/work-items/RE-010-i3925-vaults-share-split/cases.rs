// Compare both container forms to the same retained, interpreted #115 results.
use crate::{vault::*, User};
use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    mem::{offset_of, size_of},
    panic::{catch_unwind, AssertUnwindSafe},
};

#[derive(Default)]
struct Calls {
    balances: VecDeque<i64>,
    effect: String,
    debit: Option<u64>,
    delta: Option<i64>,
    error: bool,
}
thread_local! { static LOG: RefCell<Option<Calls>> = const { RefCell::new(None) }; }

pub fn balance() -> Option<i64> {
    LOG.with_borrow_mut(|log| log.as_mut().map(|c| c.balances.pop_front().unwrap()))
}
pub fn debit(n: u64) {
    LOG.with_borrow_mut(|log| {
        if let Some(c) = log {
            assert!(c.debit.replace(n).is_none());
        }
    })
}
pub fn diagnostic() {
    LOG.with_borrow_mut(|log| {
        if let Some(c) = log {
            c.error = true;
        }
    });
}
pub fn apply(v: &mut Vault, key: User, amount: i64) -> bool {
    LOG.with_borrow_mut(|log| {
        let Some(c) = log else { return false };
        assert!(c.delta.replace(amount).is_none());
        if c.effect == "drop" {
            match &mut v.followers {
                Map::Large(t) => t.clear(),
                Map::Small(q) => q.clear(),
            }
        } else if let Some(s) = c.effect.strip_prefix("rewrite:") {
            let (n, net) = s.split_once(':').unwrap();
            let record = match &mut v.followers {
                Map::Large(t) => t.get_mut(&key).unwrap(),
                Map::Small(q) => &mut q.iter_mut().find(|x| x.0 == key).unwrap().1,
            };
            record.deposited = n.parse::<i64>().unwrap() as u64;
            record.net = net.parse().unwrap();
        } else {
            assert_eq!(c.effect, "none");
        }
        true
    })
}

fn addr(s: &str) -> User {
    assert_eq!(s.len(), 40);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}
fn float(s: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(s.strip_prefix("0x").unwrap(), 16).unwrap())
}

#[test]
fn settlement_rows() {
    assert_eq!(size_of::<Option<Receipt>>(), 0xe0);
    assert_eq!(offset_of!(Receipt, keep), 0xb0);
    assert_eq!(offset_of!(Receipt, leader), 0xb8);
    assert_eq!(offset_of!(Vault, leader_commission), 0x70);
    assert_eq!(offset_of!(FollowerState, deposited), 8);
    assert_eq!(offset_of!(FollowerState, net), 16);
    for large in [false, true] {
        let mut counts = [0; 5];
        for line in include_str!("split.tsv").lines().skip(1) {
            let c: Vec<_> = line.split('\t').collect();
            let num = |i: usize| c[i].parse::<i64>().unwrap();
            let vault = addr(c[1]);
            let leader = addr(c[2]);
            let user = addr(c[3]);
            let children: Vec<_> = c[4].split(',').filter(|s| *s != "-").map(addr).collect();
            let mut amounts = BTreeMap::from([(vault, num(12))]);
            for k in &children {
                amounts.insert(*k, num(12));
            }
            for item in c[13].split(';').filter(|s| *s != "-") {
                let (k, n) = item.split_once(':').unwrap();
                amounts.insert(addr(k), n.parse().unwrap());
            }
            let relationship = match num(0) {
                0 => Relationship::Normal,
                1 => Relationship::Tagged,
                2 => Relationship::Parent(children.into_iter().collect()),
                3 => Relationship::Other,
                _ => unreachable!(),
            };
            let mut rows = BTreeMap::new();
            for item in c[11].split(';').filter(|s| *s != "-") {
                let p: Vec<_> = item.split(':').collect();
                rows.insert(
                    addr(p[0]),
                    FollowerState {
                        share: float(p[1]),
                        deposited: p[2].parse::<i64>().unwrap() as u64,
                        net: p[3].parse().unwrap(),
                        mid: [0; 3],
                        last: [0; 3],
                    },
                );
            }
            let followers = if large {
                Map::Large(rows)
            } else {
                let mut q = VecDeque::with_capacity(rows.len() + 1);
                for pair in rows.into_iter().rev() {
                    q.push_front(pair);
                }
                Map::Small(q)
            };
            let mut v = Vault {
                name: String::new(),
                description: String::new(),
                create_time: [0; 3],
                vault_address: vault,
                leader,
                followers,
                relationship,
                leader_commission: float(c[6]),
                lockup_secs: 0.,
                flag_b4: false,
                flag_b5: false,
                flag_b6: false,
                flag_b7: false,
            };
            let mut ledger = Ledger {
                prefix: [0; 149],
                balance: num(10),
                available: 0,
                amounts,
            };
            LOG.replace(Some(Calls {
                balances: [num(8), num(9)].into(),
                effect: c[14].into(),
                ..Default::default()
            }));
            let result = catch_unwind(AssertUnwindSafe(|| {
                settle(
                    &mut v,
                    &user,
                    num(7),
                    &[0; 3],
                    &mut Context(&mut ledger, 0, 0),
                    float(c[5]),
                )
            }));
            let log = LOG.take().unwrap();
            assert_eq!(ledger.balance, num(16), "{line}");
            let row = |r: &FollowerState| format!("{}:{}", r.deposited as i64, r.net);
            let final_rows: Vec<_> = match &v.followers {
                Map::Large(t) => t.values().map(row).collect(),
                Map::Small(q) => q.iter().map(|x| row(&x.1)).collect(),
            };
            let state = if final_rows.is_empty() {
                "-".to_string()
            } else {
                final_rows.join(";")
            };
            assert_eq!(state, c[17], "{line}");
            assert_eq!(log.error, c[15] == "error");
            match (c[15], &result) {
                ("none", Ok(None)) => counts[0] += 1,
                ("error", Ok(None)) => counts[1] += 1,
                ("panic_neg", Err(_)) if log.delta.is_none() && log.balances.len() == 1 => {
                    counts[2] += 1
                }
                ("panic_missing", Err(_)) if log.delta.is_some() && state == "-" => counts[3] += 1,
                ("ok", Ok(Some(r))) => {
                    let base = std::ptr::from_ref(result.as_ref().unwrap()).addr();
                    let DepositOutput::V5(fields, a, b) = &r.event else {
                        unreachable!()
                    };
                    assert_eq!(std::ptr::from_ref(fields).addr() - base, 8);
                    assert_eq!(std::ptr::from_ref(a).addr() - base, 0x30);
                    assert_eq!(std::ptr::from_ref(b).addr() - base, 0x44);
                    assert_eq!((*a, *b), (vault, user));
                    for (i, x) in fields.iter().enumerate() {
                        assert_eq!(x.to_bits(), float(c[18 + i]).to_bits(), "{line}");
                    }
                    assert_eq!(r.keep, num(23));
                    match &r.leader {
                        Some(Leader::Paid(f, key)) => {
                            assert_eq!(std::ptr::from_ref(f).addr() - base, 0xc0);
                            assert_eq!(std::ptr::from_ref(key).addr() - base, 0xc8);
                            assert_eq!((*key, c[24]), (leader, "1"));
                            assert_eq!(*f, num(25) as f64 / 1e6);
                        }
                        None => assert_eq!((num(25), c[24]), (0, "0")),
                        _ => unreachable!(),
                    }
                    assert_eq!(log.debit, Some(num(26) as u64));
                    assert_eq!(log.delta, Some(num(27)));
                    counts[4] += 1;
                }
                _ => panic!("unexpected outcome {line}"),
            }
        }
        assert_eq!(counts, [116, 7, 5, 5, 93]);
    }
}
