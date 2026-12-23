//! RE-011 #3918: the node #115 builder `0x29a6b90`'s transaction-selection loop and the pool it writes back.
//! The interpreted blocks are `research/work-items/RE-011-i3918-builder-leftovers/cases.tsv`; each row
//! carries its input (`input` column) and what the target's code executed, dropped and left over.

use std::cell::RefCell;
use std::collections::BTreeMap;

use evm::block_nonces::{EvmPool, PooledNonce};
use evm::block_select::{effective_tip, select_block, Executed, SelectableTx};
use evm::Address;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Tx {
    ty: u8,
    nonce: u64,
    fee: u128,
    gas: u64,
    cap: Option<u128>,
}

impl PooledNonce for Tx {
    fn nonce(&self) -> u64 {
        self.nonce
    }
}

impl SelectableTx for Tx {
    fn gas_limit(&self) -> u64 {
        self.gas
    }
    fn fee_cap(&self) -> u128 {
        self.fee
    }
    fn priority_cap(&self) -> Option<u128> {
        self.cap
    }
}

fn addr(hex: &str) -> Address {
    [u8::from_str_radix(hex, 16).unwrap(); 20]
}

struct Case {
    base_fee: u64,
    gas_limit: u64,
    accounts: BTreeMap<Address, u64>,
    pool: Vec<(Address, Vec<Tx>)>,
    revm: BTreeMap<(Address, u64), Option<u64>>,
}

fn parse_input(text: &str) -> Case {
    let mut case = Case {
        base_fee: 0,
        gas_limit: 0,
        accounts: BTreeMap::new(),
        pool: Vec::new(),
        revm: BTreeMap::new(),
    };
    for part in text.split(';') {
        let (key, value) = part.split_once('=').unwrap();
        if value == "-" {
            continue;
        }
        match key {
            "bf" => case.base_fee = value.parse().unwrap(),
            "gl" => case.gas_limit = value.parse().unwrap(),
            "acct" => {
                for kv in value.split(',') {
                    let (s, n) = kv.split_once(':').unwrap();
                    case.accounts.insert(addr(s), n.parse().unwrap());
                }
            }
            "pool" => {
                for entry in value.split('|') {
                    let (s, txs) = entry.split_once(':').unwrap();
                    let rows = txs
                        .split(',')
                        .map(|t| {
                            let f: Vec<&str> = t.split('/').collect();
                            Tx {
                                ty: f[0].parse().unwrap(),
                                nonce: f[1].parse().unwrap(),
                                fee: f[2].parse().unwrap(),
                                gas: f[3].parse().unwrap(),
                                cap: if f[4] == "-" { None } else { Some(f[4].parse().unwrap()) },
                            }
                        })
                        .collect();
                    case.pool.push((addr(s), rows));
                }
            }
            "revm" => {
                for e in value.split(',') {
                    let f: Vec<&str> = e.split(':').collect();
                    let gas = if f[2] == "err" { None } else { Some(f[2].parse().unwrap()) };
                    case.revm.insert((addr(f[0]), f[1].parse().unwrap()), gas);
                }
            }
            other => panic!("unknown input field {other}"),
        }
    }
    case
}

fn join<I: IntoIterator<Item = String>>(items: I, sep: &str) -> String {
    let v: Vec<String> = items.into_iter().collect();
    if v.is_empty() {
        "-".into()
    } else {
        v.join(sep)
    }
}

fn pool_text(map: &BTreeMap<Address, Vec<Tx>>, keep_empty: bool) -> String {
    join(
        map.iter().filter(|(_, rows)| keep_empty || !rows.is_empty()).map(|(s, rows)| {
            format!("{:02x}={}", s[0], rows.iter().map(|t| t.nonce.to_string()).collect::<Vec<_>>().join(","))
        }),
        " ",
    )
}

/// Run the model over one row's input; returns the row's comparable columns.
fn run(case: &Case) -> (String, String, String, u64, String) {
    let mut taken = EvmPool::default();
    for (s, rows) in &case.pool {
        taken.count += rows.len() as u64;
        taken.by_sender.insert(*s, rows.clone());
    }
    let nonces = RefCell::new(case.accounts.clone());
    let log = RefCell::new(Vec::new());
    let out = select_block(
        taken,
        case.base_fee,
        case.gas_limit,
        |s| nonces.borrow().get(s).copied().unwrap_or(0),
        |s, tx| match case.revm.get(&(*s, tx.nonce)) {
            Some(None) => {
                log.borrow_mut().push(format!("{:02x}:{}!", s[0], tx.nonce));
                Executed::Err
            }
            other => {
                log.borrow_mut().push(format!("{:02x}:{}", s[0], tx.nonce));
                *nonces.borrow_mut().entry(*s).or_insert(0) += 1;
                Executed::Ok { gas: other.copied().flatten().unwrap_or(tx.gas) }
            }
        },
    );
    let executed = join(log.into_inner(), " ");
    let dropped = join(out.dropped.iter().map(|t| format!("{}:{}", t.ty, t.nonce)), " ");
    (executed, dropped, pool_text(&out.leftovers.by_sender, true), out.leftovers.count, pool_text(&out.discarded, false))
}

#[test]
fn every_interpreted_block_matches_the_model() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-011-i3918-builder-leftovers/cases.tsv"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let mut rows = 0;
    for line in text.lines().skip(1) {
        let c: Vec<&str> = line.split('\t').collect();
        assert_eq!(c.len(), 8, "{line}");
        let case = parse_input(c[7]);
        let (executed, dropped, leftovers, count, discarded) = run(&case);
        assert_eq!(executed, c[1], "{}: executed", c[0]);
        assert_eq!(dropped, c[2], "{}: dropped", c[0]);
        assert_eq!(leftovers, c[3], "{}: leftovers", c[0]);
        assert_eq!(count.to_string(), c[4], "{}: leftovers count", c[0]);
        if c[5] != "tree" {
            let target: Vec<&str> = c[5].split(' ').filter(|e| !e.ends_with('=') && *e != "-").collect();
            let want = if target.is_empty() { "-".to_string() } else { target.join(" ") };
            assert_eq!(discarded, want, "{}: discarded", c[0]);
        }
        assert_eq!(c[6], "1", "{}: the leftovers are written back", c[0]);
        rows += 1;
    }
    assert_eq!(rows, 19);
}

#[test]
fn tip_boundaries() {
    let tx = |ty: u8, fee: u128, cap: Option<u128>| Tx { ty, nonce: 0, fee, gas: 1, cap };
    assert_eq!(effective_tip(&tx(0, 9, None), 10), None);
    assert_eq!(effective_tip(&tx(0, 10, None), 10), Some(0));
    assert_eq!(effective_tip(&tx(1, u128::MAX, None), 0), Some(u128::MAX));
    assert_eq!(effective_tip(&tx(2, 500, Some(5)), 10), Some(5));
    assert_eq!(effective_tip(&tx(2, 15, Some(500)), 10), Some(5));
    assert_eq!(effective_tip(&tx(2, 9, Some(500)), 10), None);
}

#[test]
fn saturating_gas_and_oversize_in_an_empty_block() {
    // A gas limit of u64::MAX saturates the sum and never fits; in an empty block the row is dropped and
    // the sender's later rows are discarded with the taken pool.
    let a = addr("a1");
    let mut taken = EvmPool::default();
    taken.by_sender.insert(
        a,
        vec![
            Tx { ty: 2, nonce: 1, fee: 100, gas: 1, cap: None },
            Tx { ty: 2, nonce: 0, fee: 100, gas: u64::MAX, cap: None },
        ],
    );
    let out = select_block(taken, 10, u64::MAX - 1, |_| 0, |_, _| Executed::Ok { gas: 1 });
    assert!(out.included.is_empty());
    assert_eq!(out.dropped.len(), 1);
    assert_eq!(out.discarded.get(&a).map(Vec::len), Some(1));
    assert_eq!(out.gas_used, 0);
}

#[test]
fn duplicate_nonce_replacement_and_stale_below_base_head() {
    // A replacement pair for nonce 0 (fee 90 inserted before the fee-5 original, which is
    // below the base fee 10) plus the nonce-1 successor. The highest-tip duplicate must
    // execute first; the stale below-base duplicate must then be dropped, not retained in
    // the leftovers where it would block nonce 1 in every following block.
    let a = addr("a1");
    let mut taken = EvmPool::default();
    taken.by_sender.insert(
        a,
        vec![
            Tx { ty: 2, nonce: 0, fee: 90, gas: 21_000, cap: None },
            Tx { ty: 2, nonce: 0, fee: 5, gas: 21_000, cap: None },
            Tx { ty: 2, nonce: 1, fee: 100, gas: 21_000, cap: None },
        ],
    );
    taken.count = 3;
    let nonces = RefCell::new(BTreeMap::from([(a, 0u64)]));
    let out = select_block(
        taken,
        10,
        1_000_000,
        |s| nonces.borrow().get(s).copied().unwrap_or(0),
        |s, _tx| {
            *nonces.borrow_mut().entry(*s).or_insert(0) += 1;
            Executed::Ok { gas: 21_000 }
        },
    );
    let included: Vec<(u64, u128)> = out.included.iter().map(|(_, tx, _)| (tx.nonce, tx.fee)).collect();
    assert_eq!(included, vec![(0, 90), (1, 100)]);
    assert_eq!(out.dropped.len(), 1);
    assert_eq!((out.dropped[0].nonce, out.dropped[0].fee), (0, 5));
    assert!(out.leftovers.by_sender.values().all(Vec::is_empty));
    assert_eq!(out.leftovers.count, 0);
}
