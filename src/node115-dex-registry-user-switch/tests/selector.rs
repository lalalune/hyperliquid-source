// RE-010 #3920. Project the selected row after the handler's row lookup.
#[allow(dead_code)]
#[path = "../src/main.rs"]
mod switch;
use base::l1_map::L1Map;
use switch::{set_user, DexKind, ExchangeError, PerpDex};

const NICHE: u64 = 1 << 63;

fn dispatch(row: &mut PerpDex, word: u64, user: &[u8; 20], value: bool) -> Option<(u8, u16)> {
    let tag = match word ^ NICHE {
        0 => match set_user(row, user, value) {
            Ok(()) => 0x1a2,
            Err(ExchangeError::TooMany(reason)) => {
                assert_eq!(reason, "too many users");
                0xf0
            }
            Err(ExchangeError::NotHip3) => 0x19e,
            Err(_) => unreachable!(),
        },
        selector @ (1 | 2) => {
            let Some(map) = row
                .users
                .as_mut()
                .filter(|_| matches!(row.kind, DexKind::Hip3(_)))
            else {
                return Some((15, 0x19e));
            };
            let Some(Some(flags)) = map.get_mut(user) else {
                return Some((15, 0x19d));
            };
            if selector == 1 {
                flags.1 = value;
            } else {
                flags.0 = value;
            }
            0x1a2
        }
        _ => return None,
    };
    Some((if tag == 0x1a2 { 14 } else { 15 }, tag))
}

fn hip3() -> PerpDex {
    PerpDex {
        head: [0; 111],
        kind: DexKind::Hip3("test".into()),
        pad390: [0; 15],
        users: Some(L1Map::new()),
    }
}

const OK: Option<(u8, u16)> = Some((14, 0x1a2));
const ABSENT: Option<(u8, u16)> = Some((15, 0x19d));

#[test]
fn selectors_and_isolation() {
    for count in [0, 80] {
        let mut row = hip3();
        for i in 0..count {
            row.users
                .as_mut()
                .unwrap()
                .insert([i; 20], Some((true, true)));
        }
        let other = hip3();
        let u = &[255; 20];
        for word in [0, 1, 2, NICHE + 3, u64::MAX] {
            assert_eq!(dispatch(&mut row, word, u, true), None);
        }
        assert_eq!(dispatch(&mut row, NICHE, u, false), OK);
        assert_eq!(dispatch(&mut row, NICHE + 1, u, true), ABSENT);
        assert_eq!(row.users.as_ref().unwrap().len(), count as usize);
        for (code, value, expected) in [
            (0, true, Some((false, false))),
            (1, true, Some((false, true))),
            (2, true, Some((true, true))),
            (0, true, Some((true, true))),
            (1, false, Some((true, false))),
            (0, false, None),
            (0, true, Some((false, false))),
        ] {
            assert_eq!(dispatch(&mut row, NICHE + code, u, value), OK);
            assert_eq!(row.users.as_ref().unwrap().get(u), Some(&expected));
            assert!(other.users.as_ref().unwrap().is_empty());
        }
        for i in 0..count {
            assert_eq!(
                row.users.as_ref().unwrap().get(&[i; 20]),
                Some(&Some((true, true)))
            );
        }
    }
}

#[test]
fn cap_counts_disabled_keys() {
    let mut row = hip3();
    let key = |i: u32| {
        let mut u = [0; 20];
        u[16..].copy_from_slice(&i.to_be_bytes());
        u
    };
    for i in 0..10_000 {
        assert_eq!(dispatch(&mut row, NICHE, &key(i), true), OK);
    }
    assert_eq!(dispatch(&mut row, NICHE, &key(9999), false), OK);
    assert_eq!(dispatch(&mut row, NICHE + 2, &key(9999), true), ABSENT);
    assert_eq!(
        dispatch(&mut row, NICHE, &key(10000), true),
        Some((15, 0xf0))
    );
    assert_eq!(dispatch(&mut row, NICHE, &key(9999), true), OK);
    let users = row.users.unwrap();
    assert_eq!(users.len(), 10000);
    assert_eq!(users.get(&key(9999)), Some(&Some((false, false))));
    assert!(!users.contains_key(&key(10000)));
}

#[test]
fn row_gates() {
    for word in NICHE..=NICHE + 2 {
        let mut row = hip3();
        row.kind = DexKind::Main;
        assert_eq!(dispatch(&mut row, word, &[1; 20], true), Some((15, 0x19e)));
        assert!(row.users.unwrap().is_empty());
        let mut row = hip3();
        row.users = None;
        assert_eq!(dispatch(&mut row, word, &[1; 20], true), Some((15, 0x19e)));
        assert!(row.users.is_none());
    }
}
