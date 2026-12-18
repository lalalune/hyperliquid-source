// Synthetic submit boundary for the test build only.
use super::*;

const OWNER: User = User([1; 20]);
const SUB: User = User([2; 20]);
const OTHER: User = User([3; 20]);

pub fn submit(
    s: &mut State,
    from: &User,
    to: &User,
    token: &str,
    amount: &String,
    mode: Option<u64>,
) -> Reply {
    assert!(mode.is_none());
    assert_eq!(s.prefix[0], 0);
    s.prefix[0] = 1;
    s.prefix[1..21].copy_from_slice(&from.0);
    s.prefix[21..41].copy_from_slice(&to.0);
    assert_eq!(token, "t".repeat(token.len()));
    assert_eq!(amount, &"a".repeat(amount.len()));
    s.prefix[41] = token.len() as u8;
    s.prefix[42] = amount.len() as u8;
    if s.prefix[43] == 1 {
        Err(Error::Small)
    } else {
        Ok(())
    }
}

fn state(n: usize) -> State {
    let mut s = State {
        prefix: [0; MAP],
        map: IndexMap::with_hasher(SipState { k0: 17, k1: 91 }),
    };
    if n > 0 {
        s.map.insert(SUB, OWNER);
    }
    if n > 1 {
        s.map.insert(OTHER, OWNER);
    }
    s
}
fn action(deposit: bool, t: usize, a: usize) -> Action {
    Action {
        deposit,
        sub: SUB,
        token: "t".repeat(t),
        amount: "a".repeat(a),
    }
}
fn expected(deposit: bool) -> Pair {
    if deposit {
        (OWNER, SUB)
    } else {
        (SUB, OWNER)
    }
}

#[test]
fn layout() {
    use std::mem::{offset_of, size_of};
    assert_eq!(offset_of!(State, map), MAP);
    assert_eq!(
        (
            offset_of!(Action, token),
            offset_of!(Action, amount),
            offset_of!(Action, sub),
            offset_of!(Action, deposit)
        ),
        (0, 24, 48, 68)
    );
    assert_eq!(
        (size_of::<User>(), size_of::<Pair>(), size_of::<Reply>()),
        (20, 40, 112)
    );
}
#[test]
fn wrong_owner_or_missing_before_length() {
    for deposit in [true, false] {
        for n in 0..=2 {
            for missing in [true, false] {
                let mut s = state(n);
                if missing {
                    s.map.swap_remove(&SUB);
                    s.map.insert(OTHER, OWNER);
                } else if n > 0 {
                    s.map.insert(SUB, OTHER);
                }
                let a = action(deposit, 101, 101);
                let Err(Error::Invalid((x, y))) = transfer(&mut s, &OWNER, &a) else {
                    panic!()
                };
                assert!((x, y) == expected(deposit));
                assert_eq!(s.prefix[0], 0);
            }
        }
    }
}
#[test]
fn boundaries_and_order() {
    for n in [1, 2] {
        for deposit in [true, false] {
            for t in [0, 99, 100, 101] {
                for m in [0, 99, 100, 101] {
                    let mut s = state(n);
                    let a = action(deposit, t, m);
                    let r = transfer(&mut s, &OWNER, &a);
                    if t > 100 {
                        let Err(Error::Long(address)) = r else {
                            panic!()
                        };
                        // Only the token path initializes the extra word.
                        assert_eq!(unsafe { address.assume_init() }, &a.token as *const String);
                    } else if m > 100 {
                        assert!(matches!(r, Err(Error::Long(_))));
                    } else {
                        assert!(r.is_ok());
                        let (x, y) = expected(deposit);
                        assert_eq!(&s.prefix[1..21], &x.0);
                        assert_eq!(&s.prefix[21..41], &y.0);
                        assert_eq!(&s.prefix[41..43], &[t as u8, m as u8]);
                    }
                    assert_eq!(s.prefix[0], u8::from(t <= 100 && m <= 100));
                }
            }
        }
    }
}
#[test]
fn submit_error_propagates() {
    let mut s = state(2);
    s.prefix[43] = 1;
    assert!(matches!(
        transfer(&mut s, &OWNER, &action(true, 1, 1)),
        Err(Error::Small)
    ));
    assert_eq!(s.prefix[0], 1);
}
