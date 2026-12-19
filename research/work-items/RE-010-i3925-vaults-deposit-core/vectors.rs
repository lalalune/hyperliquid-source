// Replay the pre-existing target-derived rows without executing captured code.
use crate::{err::L1Err, vault::*, User};
use std::{
    cell::Cell,
    collections::BTreeMap,
    mem::{offset_of, size_of},
    panic::{catch_unwind, AssertUnwindSafe},
};

thread_local! {
    static SETTLED:Cell<Option<i64>>=const { Cell::new(None) };
    static REPORTS:Cell<usize>=const { Cell::new(0) };
}
pub fn settled(equity: i64) {
    assert_eq!(SETTLED.replace(Some(equity)), None);
}
pub fn reported() {
    REPORTS.set(REPORTS.get() + 1);
}

#[test]
fn layout() {
    assert_eq!(size_of::<Result<DepositOutput, L1Err>>(), 176);
    // Inspect the actual Result, including the enclosing error niche.
    let ok: Result<DepositOutput, L1Err> = Ok(DepositOutput::V4(1., [0; 20]));
    let base = std::ptr::from_ref(&ok).addr();
    let Ok(DepositOutput::V4(amount, addr)) = &ok else {
        unreachable!()
    };
    assert_eq!(std::ptr::from_ref(amount).addr() - base, 8);
    assert_eq!(std::ptr::from_ref(addr).addr() - base, 16);
    let err: Result<DepositOutput, L1Err> = Err(L1Err::V45);
    let Err(payload) = &err else { unreachable!() };
    assert_eq!(
        std::ptr::from_ref(payload).addr() - std::ptr::from_ref(&err).addr(),
        16
    );
    assert_eq!(size_of::<Vault>(), 184);
    assert_eq!(size_of::<Context>(), 24);
    assert_eq!(size_of::<FollowerState>(), 48);
    assert_eq!(offset_of!(Ledger, balance), 0x4a8);
    assert_eq!(offset_of!(FollowerState, last), 0x24);
    assert_eq!(offset_of!(Vault, vault_address), 0x8c);
    assert_eq!(offset_of!(Vault, leader), 0xa0);
    assert_eq!(offset_of!(Vault, flag_b5), 0xb5);
    #[cfg(not(split))]
    {
        assert_eq!(offset_of!(Vault, relationship), 0);
        assert_eq!(offset_of!(Vault, followers), 0x50);
    }
    #[cfg(split)]
    {
        assert_eq!(offset_of!(Vault, relationship), 0x50);
        assert_eq!(offset_of!(Vault, followers), 0x30);
    }
}

fn bytes<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}
fn time(s: &str) -> Time {
    let raw = bytes::<12>(s);
    std::array::from_fn(|i| u32::from_le_bytes(raw[4 * i..4 * i + 4].try_into().unwrap()))
}
fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.strip_prefix("0x").unwrap(), 16).unwrap()
}
fn items(s: &str) -> impl Iterator<Item = &str> {
    s.split(',').filter(|&v| v != "-")
}

#[test]
fn vectors() {
    let mut counts = [0; 5];
    for row in include_str!("cases.tsv").lines().skip(1) {
        let c: Vec<_> = row.split('\t').collect();
        assert_eq!(c.len(), 26);
        let mode = c[1].parse::<u64>().unwrap();
        // No invalid Rust discriminants. The split control accepts the
        // synthetic high word of the mode-1 cases as an extra field.
        if mode > 2 && !cfg!(split) {
            counts[4] += 1;
            continue;
        }
        let user: User = bytes(c[7]);
        let address = bytes(c[5]);
        let mut amounts = BTreeMap::from([(address, c[13].parse().unwrap())]);
        let children = items(c[12])
            .map(|x| {
                let (k, v) = x.split_once('=').unwrap();
                let key = bytes(k);
                amounts.insert(key, v.parse().unwrap());
                key
            })
            .collect();
        let relationship = match mode as u32 {
            0 => Relationship::Normal,
            #[cfg(not(split))]
            1 => Relationship::Tagged,
            #[cfg(split)]
            1 => Relationship::Tagged((mode >> 32) as u32),
            2 => Relationship::Parent(children),
            _ => panic!("unknown mode"),
        };
        let records: BTreeMap<User, _> = items(c[14])
            .map(|s| {
                let a: Vec<_> = s.split(':').collect();
                (
                    bytes(a[0]),
                    FollowerState {
                        share: f64::from_bits(hex(a[1])),
                        deposited: a[2].parse().unwrap(),
                        net: a[3].parse().unwrap(),
                        mid: time(a[4]),
                        last: time(a[5]),
                    },
                )
            })
            .collect();
        let followers = match c[4] {
            "btree" => Map::Large(records),
            "deque" => Map::Small(records.into_iter().collect()),
            _ => panic!("storage"),
        };
        let mut v = Vault {
            name: String::new(),
            description: String::new(),
            create_time: [0; 3],
            vault_address: address,
            leader: bytes(c[6]),
            followers,
            leader_commission: 0.,
            lockup_secs: 0.,
            relationship,
            flag_b4: false,
            flag_b5: c[2] == "1",
            flag_b6: false,
            flag_b7: false,
        };
        let mut ledger = Ledger {
            prefix: [0; 149],
            balance: c[10].parse().unwrap(),
            available: c[9].parse().unwrap(),
            amounts,
        };
        let amount = c[8].parse().unwrap();
        let bypass = c[3].parse::<u64>().unwrap() as u8 != 0;
        let now = time(c[11]);
        SETTLED.set(None);
        REPORTS.set(0);
        let result = catch_unwind(AssertUnwindSafe(|| {
            deposit(
                &mut v,
                &user,
                amount,
                &now,
                bypass,
                &mut Context(&mut ledger, 0, 0),
            )
        }));
        match (c[15], result) {
            ("ok", Ok(Ok(DepositOutput::V4(value, dst)))) => {
                counts[0] += 1;
                assert_eq!((value.to_bits(), dst), (hex(c[17]), bytes(c[18])));
                assert_eq!(SETTLED.get(), Some(c[19].parse().unwrap()));
                assert_eq!(REPORTS.get(), items(c[20]).count());
                assert_eq!(ledger.balance, c[21].parse::<i64>().unwrap());
                let rec = match &v.followers {
                    Map::Large(t) => &t[&user],
                    Map::Small(q) => &q.iter().find(|p| p.0 == user).unwrap().1,
                };
                assert_eq!(
                    (rec.deposited, rec.net, rec.mid, rec.last),
                    (
                        c[22].parse().unwrap(),
                        c[23].parse().unwrap(),
                        time(c[24]),
                        time(c[25])
                    )
                );
            }
            ("err", Ok(Err(e))) => {
                counts[1] += 1;
                let code = match e {
                    L1Err::V2 => 2,
                    L1Err::V9 => 9,
                    L1Err::V22 => 22,
                    L1Err::V23 => 23,
                    L1Err::V45 => 45,
                    _ => panic!("error"),
                };
                assert_eq!(code, hex(c[16]), "{}", c[0]);
                assert_eq!(SETTLED.get(), None);
            }
            (outcome, Err(panic)) => {
                let text = panic
                    .downcast_ref::<String>()
                    .map(|v| v.as_str())
                    .or_else(|| panic.downcast_ref::<&str>().copied())
                    .unwrap();
                match outcome {
                    "panic_neg" => {
                        assert!(text.contains("TryFromIntError"));
                        counts[2] += 1;
                    }
                    "panic_missing" => {
                        assert!(text.contains("Option::unwrap"));
                        counts[3] += 1;
                    }
                    _ => panic!("{} {text}", c[0]),
                }
            }
            _ => panic!("unexpected result for {}", c[0]),
        }
    }
    assert_eq!(
        counts,
        if cfg!(split) {
            [64, 125, 7, 4, 0]
        } else {
            [47, 96, 3, 3, 51]
        }
    );
}
