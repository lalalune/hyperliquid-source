use std::{mem::MaybeUninit, sync::LazyLock};
#[allow(dead_code)]
#[path = "../../../research/work-items/RE-004-node115-defaults-and-chain-next/lib.rs"]
mod prior;

type Key = [u8; 20];

use prior::PerpUserDefault as Account;
#[repr(C)]
pub struct State {
    pre: [u64; 12],
    accounts: [u64; 29],
    oracle: [u64; 3],
}
#[repr(C)]
pub struct Check<'a> {
    keys: &'a [Key; 2],
    state: &'a State,
    asset: &'a u64,
    qty: &'a u64,
    price: &'a u64,
    mark: &'a std::cell::Cell<i64>,
    unused: &'a u64,
}
#[repr(C)]
struct Summary {
    value: i64,
    margin: u64,
    rest: [u64; 2],
}
#[repr(C)]
struct Position {
    tag: u32,
    divisor: u32,
    acc: i64,
    size: i64,
    tail: [u64; 5],
}
#[repr(C)]
struct Updated {
    pos: Position,
    balance: i64,
}
#[repr(C)]
struct Failure {
    code: u16,
    payload: MaybeUninit<[u64; 13]>,
}

#[cfg(not(test))]
unsafe extern "Rust" {
    fn lookup<'a>(map: &'a [u64; 29], user: &Key) -> Option<&'a Account>;
    fn cross(
        a: &Account,
        all: bool,
        req: u8,
        cap: MaybeUninit<u8>,
        oracle: &[u64; 3],
        meta: &State,
    ) -> Summary;
    fn position(a: &Account, asset: u64, state: &State) -> Position;
    fn update(
        pos: &mut Position,
        price: u64,
        change: i64,
        balance: i64,
        floor: i64,
        mark: i64,
    ) -> Updated;
    fn discard(err: &mut Failure);
    #[track_caller]
    fn report(kind: u8);
}
static EMPTY: LazyLock<Account> = LazyLock::new(prior::perp_default);

macro_rules! arithmetic {
    ($value:expr,$code:expr) => {
        match $value {
            Some(v) => v,
            None => {
                unsafe {
                    discard(&mut Failure {
                        code: $code,
                        payload: MaybeUninit::uninit(),
                    })
                };
                return None;
            }
        }
    };
}
#[inline(always)]
fn product(mark: i64, size: i64) -> Option<i64> {
    if mark < 0 {
        return None;
    }
    mark.checked_mul(size)
}
// Object-only ABI experiment. The six declarations are unresolved.
// Tests bind only deterministic local fixtures below.
pub unsafe fn side(c: &Check, side: u32) -> Option<bool> {
    let [first, second] = c.keys;
    let key = if side == 0 { *first } else { *second };
    let s = c.state;
    let a = unsafe { lookup(&s.accounts, &key) }.unwrap_or(&EMPTY);
    let sum = unsafe { cross(a, false, 1, MaybeUninit::uninit(), &s.oracle, s) };
    let m = i64::try_from(sum.margin).unwrap();
    let value = sum.value;
    let balance = a.extra as i64;
    let gap = value.checked_sub(m).unwrap_or_else(|| {
        unsafe { report(0) };
        sum.value.saturating_sub(m)
    });
    let floor = arithmetic!(balance.checked_sub(gap.max(0)), 196);
    let mut pos = unsafe { position(a, *c.asset, s) };
    let q = i64::try_from(*c.qty).unwrap();
    let delta = if side as u8 == 0 { q } else { -q };
    let u = unsafe { update(&mut pos, *c.price, delta, balance, floor, c.mark.get()) };
    let Position { tag, size, acc, .. } = u.pos;
    if tag == 2 {
        return None;
    }
    let rest = arithmetic!(value.checked_sub(balance), 196);
    let rest = arithmetic!(rest.checked_add(u.balance), 195);
    let change = if tag == 0 {
        product(c.mark.get(), delta)?
    } else {
        0
    };
    let rest = arithmetic!(rest.checked_add(change), 195);
    let mut other = product(c.mark.get(), size).unwrap();
    if tag == 1 {
        other = other.checked_add(acc).unwrap_or_else(|| {
            unsafe { report(0) };
            other.saturating_add(acc)
        });
    }
    Some(((rest >= -100) as u8 & ((tag as u8 ^ 1) | (other >= -100) as u8)) != 0)
}

#[cfg(test)]
use fixtures::*;
#[cfg(test)]
mod fixtures {
    use super::*;
    use std::{
        cell::RefCell,
        mem::{offset_of, size_of},
    };

    #[derive(Default, Clone, Copy)]
    struct Input {
        tag: u32,
        value: i64,
        margin: u64,
        extra: i64,
        size: i64,
        acc: i64,
        mark: i64,
        qty: u64,
        side: u32,
        minimum: bool,
    }
    #[derive(Debug, PartialEq)]
    enum Event {
        User(u8),
        Position,
        Update(i64, i64),
        Drop(u16),
        Report,
    }
    use Event::*;
    thread_local! {
        static INPUT:RefCell<Input>=RefCell::new(Input::default());
        static EVENTS:RefCell<Vec<Event>>=const {RefCell::new(Vec::new())};
    }
    fn log(e: Event) {
        EVENTS.with_borrow_mut(|v| v.push(e))
    }
    pub(super) unsafe fn lookup<'a>(_: &'a [u64; 29], key: &Key) -> Option<&'a Account> {
        static MIN: LazyLock<Account> = LazyLock::new(|| Account {
            extra: i64::MIN as u64,
            ..Account::default()
        });
        log(User(key[0]));
        INPUT.with_borrow(|i| i.minimum.then(|| &*MIN))
    }
    pub(super) unsafe fn cross(
        a: &Account,
        all: bool,
        req: u8,
        _: MaybeUninit<u8>,
        o: &[u64; 3],
        s: &State,
    ) -> Summary {
        assert!(
            !all && req == 1
                && a.extra == INPUT.with_borrow(|i| if i.minimum { 1 << 63 } else { 0 })
                && std::ptr::eq(o, &s.oracle)
        );
        INPUT.with_borrow(|i| Summary {
            value: i.value,
            margin: i.margin,
            rest: [0; 2],
        })
    }
    pub(super) unsafe fn position(_: &Account, asset: u64, _: &State) -> super::Position {
        assert_eq!(asset, 10_001);
        log(Event::Position);
        super::Position {
            tag: 0,
            divisor: 1,
            acc: 0,
            size: 0,
            tail: [0; 5],
        }
    }
    pub(super) unsafe fn update(
        p: &mut super::Position,
        price: u64,
        delta: i64,
        balance: i64,
        floor: i64,
        mark: i64,
    ) -> Updated {
        assert_eq!(
            (p.divisor, price, balance),
            (
                1,
                99,
                INPUT.with_borrow(|i| if i.minimum { i64::MIN } else { 0 })
            )
        );
        log(Update(delta, floor));
        INPUT.with_borrow(|i| {
            assert_eq!(i.mark, mark);
            Updated {
                pos: super::Position {
                    tag: i.tag,
                    divisor: 1,
                    acc: i.acc,
                    size: i.size,
                    tail: [0; 5],
                },
                balance: i.extra,
            }
        })
    }
    pub(super) unsafe fn discard(e: &mut Failure) {
        log(Drop(e.code))
    }
    pub(super) unsafe fn report(kind: u8) {
        assert_eq!(kind, 0);
        log(Report)
    }
    fn run(i: Input) -> (u8, Vec<Event>) {
        INPUT.set(i);
        EVENTS.set(vec![]);
        let c = Check {
            keys: &[[1; 20], [2; 20]],
            state: &State {
                pre: [0; 12],
                accounts: [0; 29],
                oracle: [0; 3],
            },
            asset: &10_001,
            qty: &i.qty,
            price: &99,
            mark: &std::cell::Cell::new(i.mark),
            unused: &0,
        };
        let result = unsafe { side(&c, i.side) };
        (result.map_or(2, u8::from), EVENTS.take())
    }
    #[test]
    fn fields() {
        assert_eq!(size_of::<Account>(), 120);
        assert_eq!(offset_of!(Account, extra), 0x48);
        assert_eq!(offset_of!(State, accounts), 0x60);
        assert_eq!(offset_of!(State, oracle), 0x148);
        assert_eq!(size_of::<Check>(), 56);
        assert_eq!(size_of::<super::Position>(), 64);
        assert_eq!(offset_of!(Updated, balance), 64);
        assert_eq!(size_of::<Failure>(), 112);
    }
    #[test]
    fn tag_matrix() {
        let matrix = include_str!("../risk-position-family-115/margin-tag-3916/matrix.tsv");
        assert_eq!(matrix.lines().count(), 256);
        for (tag, line) in matrix.lines().enumerate() {
            let mut output = format!("{tag}\t");
            for extra in -101..=-99 {
                for size in -101..=-99 {
                    let (r, _) = run(Input {
                        tag: tag as u32,
                        extra,
                        size,
                        mark: 1,
                        ..Input::default()
                    });
                    output.push(char::from(b'0' + r));
                }
            }
            assert_eq!(output, line);
        }
        assert_eq!(
            run(Input {
                tag: 258,
                mark: 1,
                ..Input::default()
            })
            .0,
            1
        );
    }
    #[test]
    fn side_and_gap() {
        for (side, key, delta) in [(0, 1, 7), (1, 2, -7), (256, 2, 7), (257, 2, -7)] {
            assert_eq!(
                run(Input {
                    side,
                    qty: 7,
                    value: 11,
                    margin: 3,
                    ..Input::default()
                }),
                (1, vec![User(key), Event::Position, Update(delta, -8)])
            );
        }
    }
    #[test]
    fn saturation_and_rejection() {
        assert_eq!(
            run(Input {
                minimum: true,
                value: 1,
                ..Input::default()
            }),
            (2, vec![User(1), Drop(196)])
        );
        assert_eq!(
            run(Input {
                minimum: true,
                ..Input::default()
            }),
            (
                2,
                vec![User(1), Event::Position, Update(0, i64::MIN), Drop(196)]
            )
        );
        let i = Input {
            value: i64::MIN,
            margin: 1,
            ..Input::default()
        };
        assert_eq!(
            run(i),
            (0, vec![User(1), Report, Event::Position, Update(0, 0)])
        );
        let i = Input {
            tag: 1,
            mark: 1,
            size: i64::MAX,
            acc: 1,
            ..Input::default()
        };
        assert_eq!(
            run(i),
            (1, vec![User(1), Event::Position, Update(0, 0), Report])
        );
        let i = Input {
            extra: i64::MAX,
            value: 1,
            ..Input::default()
        };
        assert_eq!(
            run(i),
            (2, vec![User(1), Event::Position, Update(0, -1), Drop(195)])
        );
        let i = Input {
            extra: i64::MAX,
            qty: 1,
            mark: 1,
            ..Input::default()
        };
        assert_eq!(
            run(i),
            (2, vec![User(1), Event::Position, Update(1, 0), Drop(195)])
        );
        for i in [
            Input {
                mark: -1,
                ..Input::default()
            },
            Input {
                mark: 2,
                qty: i64::MAX as u64,
                ..Input::default()
            },
        ] {
            assert_eq!(run(i).0, 2);
        }
        for i in [
            Input {
                mark: -1,
                tag: 1,
                ..Input::default()
            },
            Input {
                mark: 2,
                size: i64::MAX,
                ..Input::default()
            },
            Input {
                qty: u64::MAX,
                ..Input::default()
            },
            Input {
                margin: u64::MAX,
                ..Input::default()
            },
        ] {
            assert!(std::panic::catch_unwind(|| run(i)).is_err());
        }
    }
}
