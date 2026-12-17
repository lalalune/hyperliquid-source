//! Replays vectors produced by executing node #115 code with
//! `tools/x86_115.py` (`research/work-items/RE-011-node115-undo-account-arms/emulate.py`):
//! the account arms of the journal undo dispatcher `0x5be3400` (tags 0, 1, 3,
//! 4, 5, 6, 7 and 11) over hashbrown account maps, with the panic entry and
//! the counted-reference slow drop `0x5bde820` stubbed.
use node115_sstore_journaled::*;
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

fn hex_bytes<const N: usize>(s: &str) -> [u8; N] {
    let v: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|k| u8::from_str_radix(&s[k..k + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

/// Big-endian hex of a u256 to little-endian limbs.
fn word(s: &str) -> Word {
    assert_eq!(s.len(), 64);
    let mut w = [0u64; 4];
    for (k, limb) in w.iter_mut().enumerate() {
        let end = 64 - 16 * k;
        *limb = u64::from_str_radix(&s[end - 16..end], 16).unwrap();
    }
    w
}

/// A pool index, or `x<hex>` for a hash outside the pool.
fn code_hash(hashes: &[[u8; 32]], s: &str) -> [u8; 32] {
    match s.strip_prefix('x') {
        Some(hex) => hex_bytes(hex),
        None => hashes[s.parse::<usize>().unwrap()],
    }
}

/// Native panic Locations (`entry.rs`, line:column) of the account arms.
fn location(tag: u8, fault: RevertFault) -> &'static str {
    match (tag, fault) {
        (0, RevertFault::MissingAccount) => "319:41",
        (1, RevertFault::MissingAccount) => "334:55",
        (1, RevertFault::MissingTarget) => "352:57",
        (3, RevertFault::MissingAccount) => "360:55",
        (4, RevertFault::MissingAccount) => "365:49",
        (4, RevertFault::MissingTarget) => "367:45",
        (5, RevertFault::MissingAccount) => "374:41",
        (6, RevertFault::MissingAccount) => "377:58",
        (7, RevertFault::MissingAccount) => "384:60",
        (11, RevertFault::MissingAccount) => "431:51",
        other => panic!("no native arm for {other:?}"),
    }
}

struct Final {
    address: Address,
    status: u8,
    balance: Word,
    nonce: u64,
    code_hash: [u8; 32],
    code: String,
}

/// Each case undoes one record over the accounts the target's map held. The
/// state after the arm (after a panic too, where tags 1 and 4 have already
/// written the first account) must equal the executed result. A code
/// reference with native count N is an `Arc` with N strong references, N - 1
/// of them held by the test; a released reference must leave N - 1, and the
/// value must be dropped exactly when the target called the slow drop.
#[test]
fn account_undo_arms_match_executed_0x5be3400() {
    let mut addresses: Vec<Address> = vec![];
    let mut hashes: Vec<[u8; 32]> = vec![];
    let mut case: Option<(String, Entry, bool)> = None;
    let mut init: BTreeMap<Address, Account> = BTreeMap::new();
    let mut fin: Vec<Final> = vec![];
    let mut held: Vec<Arc<Vec<u8>>> = vec![];
    let mut weak: BTreeMap<Address, Weak<Vec<u8>>> = BTreeMap::new();
    let mut outcome = String::new();
    let mut released: Option<(usize, usize)> = None;
    let mut tally: BTreeMap<(u8, String), usize> = BTreeMap::new();
    for line in include_str!("emulated-undo-accounts.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let f: Vec<&str> = line.split(' ').collect();
        let index = |s: &str| s.parse::<usize>().unwrap();
        match f[0] {
            "address" => addresses.push(hex_bytes(f[2])),
            "hash" => hashes.push(hex_bytes(f[2])),
            "case" => {
                let first = addresses[index(f[4])];
                let tag: u8 = f[3].parse().unwrap();
                let entry = match tag {
                    0 => Entry::AccountWarmed { address: first },
                    1 => Entry::AccountDestroyed {
                        mode: f[6].parse().unwrap(),
                        address: first,
                        target: addresses[index(f[5])],
                        had_balance: word(f[7]),
                    },
                    3 => Entry::BalanceChange {
                        address: first,
                        old_balance: word(f[7]),
                    },
                    4 => Entry::BalanceTransfer {
                        from: first,
                        to: addresses[index(f[5])],
                        balance: word(f[7]),
                    },
                    5 => Entry::NonceChange {
                        address: first,
                        previous_nonce: f[8].parse().unwrap(),
                    },
                    6 => Entry::NonceBump { address: first },
                    7 => Entry::AccountCreated {
                        address: first,
                        globally: match f[6] {
                            "0" => false,
                            "1" => true,
                            other => panic!("bool byte {other}"),
                        },
                    },
                    11 => Entry::CodeChange { address: first },
                    t => panic!("tag {t}"),
                };
                assert_eq!(entry.tag(), tag);
                // Only tag 2 reads the flag; the whole byte is tested natively.
                case = Some((line.to_string(), entry, f[2] != "0"));
                fin.clear();
                held.clear();
                weak.clear();
                released = None;
            }
            "init" => {
                let address = addresses[index(f[1])];
                let code = match f[6] {
                    "-" => None,
                    n => {
                        let code = Arc::new(address.to_vec());
                        for _ in 1..index(n) {
                            held.push(Arc::clone(&code));
                        }
                        weak.insert(address, Arc::downgrade(&code));
                        Some(code)
                    }
                };
                let account = Account {
                    status: f[2].parse().unwrap(),
                    balance: word(f[3]),
                    nonce: f[4].parse().unwrap(),
                    code_hash: code_hash(&hashes, f[5]),
                    code,
                    ..Account::default()
                };
                assert!(init.insert(address, account).is_none());
            }
            "outcome" => outcome = f[1].to_string(),
            "final" => fin.push(Final {
                address: addresses[index(f[1])],
                status: f[2].parse().unwrap(),
                balance: word(f[3]),
                nonce: f[4].parse().unwrap(),
                code_hash: code_hash(&hashes, f[5]),
                code: f[6].to_string(),
            }),
            "released" => released = Some((index(f[1]), index(f[2]))),
            "end" => {
                let (label, entry, flag) = case.take().unwrap();
                // Moved, not cloned: a clone would add strong references.
                let mut accounts = std::mem::take(&mut init);
                let got = revert_entry(&mut accounts, &entry, flag);
                match (got, outcome.strip_prefix("panic:")) {
                    (Ok(()), None) => {}
                    (Err(fault), Some(at)) => {
                        assert_eq!(location(entry.tag(), fault), at, "{label}")
                    }
                    (got, _) => panic!("{label}: model {got:?}, target {outcome}"),
                }
                assert_eq!(accounts.len(), fin.len(), "{label}: accounts");
                for want in &fin {
                    let a = &accounts[&want.address];
                    let got = (a.status, a.balance, a.nonce, a.code_hash);
                    let expected = (want.status, want.balance, want.nonce, want.code_hash);
                    assert_eq!(got, expected, "{label}: account after the arm");
                    match (&a.code, want.code.as_str()) {
                        (None, "-") => {}
                        (Some(code), n) => {
                            assert_eq!(Arc::strong_count(code), index(n), "{label}: code count")
                        }
                        (None, n) => panic!("{label}: code released, target keeps count {n}"),
                    }
                }
                if let Some((count, slow_drops)) = released {
                    let Entry::CodeChange { address } = entry else {
                        panic!("{label}: release outside tag 11")
                    };
                    let w = &weak[&address];
                    assert_eq!(w.strong_count(), count, "{label}: references left");
                    assert_eq!(
                        usize::from(w.upgrade().is_none()),
                        slow_drops,
                        "{label}: drop"
                    );
                }
                *tally.entry((entry.tag(), outcome.clone())).or_insert(0) += 1;
            }
            other => panic!("record {other}"),
        }
    }
    assert!(case.is_none());
    assert_eq!(tally.values().sum::<usize>(), 1600);
    for (tag, at) in [
        (0, "319:41"),
        (1, "334:55"),
        (1, "352:57"),
        (3, "360:55"),
        (4, "365:49"),
        (4, "367:45"),
        (5, "374:41"),
        (6, "377:58"),
        (7, "384:60"),
        (11, "431:51"),
    ] {
        assert!(
            tally.contains_key(&(tag, format!("panic:{at}"))),
            "{tag} {at}"
        );
        assert!(tally.contains_key(&(tag, "ok".to_string())), "{tag} ok");
    }
}
