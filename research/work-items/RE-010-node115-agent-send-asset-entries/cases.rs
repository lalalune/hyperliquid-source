//! Parser and submit boundary for the independent Rust tests.
use super::*;
use std::cell::Cell;

thread_local! { static RELEASES: Cell<usize> = const { Cell::new(0) }; }
static CLEANUP: Cleanup = Cleanup {
    pad: [0; 4],
    finish: |storage, a, b| {
        assert_eq!((a, b), (55, 91));
        assert_eq!(*storage, [37; 8]);
        RELEASES.set(RELEASES.get() + 1);
    },
};
const NONCE: u64 = 0x1234_5678_9abc_def0;

fn user(hex: &str) -> User {
    assert_eq!(hex.len(), 40);
    User(std::array::from_fn(|i| {
        u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap()
    }))
}

pub fn parse(s: &mut State, texts: &Texts, extra: &mut Option<u64>) -> Result<Order, Error> {
    assert!(extra.is_none());
    let [dest, from, to, token, amount, sub] = texts.0;
    assert_eq!(
        [from.as_str(), to, token, amount],
        ["spot", "pool", "T", "1.23"]
    );
    if dest.is_empty() {
        return Err(Error::Last);
    }
    let user_key = user(dest);
    let flag = (sub != "-").then(|| user(sub));
    s.prefix[8..28].copy_from_slice(&user_key.0);
    s.prefix[28] = flag.is_some() as u8;
    if let Some(key) = flag {
        s.prefix[29..49].copy_from_slice(&key.0);
    }
    Ok(Order {
        user: user_key,
        flag,
        sides: Sides {
            a: None,
            b: Some(1),
            index: 1,
            amount: 123,
        },
        extra: (s.prefix[0] == 1).then(|| Guard {
            table: &CLEANUP,
            a: 55,
            b: 91,
            data: [37; 8],
        }),
    })
}

pub fn submit(s: &mut State, caller: &User, order: Order, nonce: Option<u64>) -> Check {
    assert_eq!(caller.0, [0x11; 20]);
    assert_eq!(nonce, Some(NONCE));
    assert_eq!(order.user.0, s.prefix[8..28]);
    assert_eq!(order.flag.is_some(), s.prefix[28] == 1);
    if let Some(sub) = order.flag {
        assert_eq!(sub.0, s.prefix[29..49]);
    }
    let side = order.sides;
    assert_eq!(
        (side.a, side.b, side.index, side.amount),
        (None, Some(1), 1, 123)
    );
    assert_eq!(order.extra.is_some(), s.prefix[0] == 1);
    assert_eq!(RELEASES.get(), 0);
    s.prefix[1] += 1;
    if s.prefix[2] == 1 {
        Err(Error::Last)
    } else {
        Ok(())
    }
}

#[test]
fn owners() {
    let mut s = State {
        prefix: [0; MAP],
        map: IndexMap::with_hasher(SipState::default()),
    };
    let caller = User([0x11; 20]);
    let cases = include_str!("owners.tsv");
    assert_eq!(cases.lines().count(), 225);
    for case in cases.lines().skip(1) {
        let mut fields = case.split('\t');
        s.map.clear();
        for row in fields.next().unwrap().split(',').filter(|s| *s != "-") {
            s.map.insert(user(&row[..40]), user(&row[40..]));
        }
        let sub = fields.next().unwrap();
        let dest = fields.next().unwrap();
        let allowed = match fields.next().unwrap() {
            "418" => true,
            "409" => false,
            _ => panic!("unrecognized reply"),
        };
        let mut action = Action {
            texts: [dest, "spot", "pool", "T", "1.23", sub].map(str::to_owned),
            number: NONCE,
        };
        for guard in [0, 1] {
            for fail in [0, 1] {
                s.prefix[..3].copy_from_slice(&[guard, 0, fail]);
                RELEASES.set(0);
                let result = agent(&mut s, &caller, &action);
                assert_eq!(s.prefix[1], allowed as u8);
                assert_eq!(RELEASES.get(), guard as usize);
                assert!(
                    matches!(
                        (allowed, fail, result),
                        (false, _, Err(Error::Mismatch))
                            | (true, 0, Ok(()))
                            | (true, 1, Err(Error::Last))
                    ),
                    "{case}"
                );
            }
        }
        action.texts[0].clear();
        s.prefix[1] = 0;
        RELEASES.set(0);
        assert!(matches!(agent(&mut s, &caller, &action), Err(Error::Last)));
        assert_eq!((s.prefix[1], RELEASES.get()), (0, 0));
    }
}
