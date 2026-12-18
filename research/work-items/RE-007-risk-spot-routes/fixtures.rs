// Local ABI fixtures exercise only this Rust implementation.
use std::cell::Cell;
use std::mem::{offset_of, size_of};
use std::panic::Location;
thread_local! { static REPORTS: Cell<u8> = const { Cell::new(0) }; }
const WHO: User = [3; 20];
fn sample(bid: bool) -> Order {
    Order {
        lots: Some(7),
        trigger: [0; 9],
        kind: Kind::C([1; 6]),
        price: 100,
        market: 0,
        bid,
        flag: false,
        client: Some([4; 16]),
    }
}
fn state<const G: usize>() -> State<G> {
    State {
        header: [0; 18],
        pairs: vec![Pair {
            tokens: [10, 20],
            tail: [0; 2],
        }],
        body: [0; 0x7bc - 168],
        enabled: true,
        gap: [0; G],
        restricted: [0; 3],
    }
}
unsafe fn restrict(set: &mut [u64; 3], user: User) {
    assert_eq!(user, WHO);
    set[0] += 1
}
unsafe fn report(n: u32, _: &Location) {
    assert_eq!(n, 9);
    REPORTS.set(REPORTS.get() + 1)
}
fn response(mode: u64) -> Reply {
    match mode {
        0 => None,
        1 => Some(Err(Failure::Borrow(29))),
        _ => Some(Ok(vec![91])),
    }
}
macro_rules! calls {
    ($s:ty,$pre:ident,$plan:ident,$adjust:ident) => {
        unsafe fn $pre(u: User, _: &Order, _: &Extras, s: &mut $s) {
            assert_eq!(u, WHO);
            s.header[1] += 1
        }
        unsafe fn $plan(o: &Order, u: User, s: &mut $s) -> Plan {
            assert_eq!(u, WHO);
            assert_eq!(s.header[1], 1);
            s.header[2] += 1;
            match s.header[0] {
                0 => Err(()),
                1 => Ok(Err(1)),
                _ => Ok(Ok((
                    Order {
                        lots: Some(3),
                        ..*o
                    },
                    10,
                    20,
                    99,
                ))),
            }
        }
        unsafe fn $adjust(s: &mut $s, i: Special) -> Reply {
            assert!(s.enabled);
            assert_eq!(i.user, WHO);
            assert_eq!(i.order.lots, Some(3));
            assert_eq!(i.order.client, Some([4; 16]));
            assert_eq!((i.base, i.quote, i.need), (10, 20, 99));
            assert!(matches!(i.extra, Extras::Present(_)));
            s.header[3] += 1;
            response(s.header[4])
        }
    };
}
calls!(Wide, pre_w, plan_w, adjust_w);
calls!(Short, pre_s, plan_s, adjust_s);
macro_rules! ordinary {
    ($name:ident,$s:ty,$prefix:ty) => {
        unsafe fn $name(
            s: &mut $s,
            u: User,
            n: u64,
            token: u64,
            d: Descriptor,
            i: Normal,
            _: &Location,
        ) -> ($prefix, Reply) {
            assert_eq!(u, WHO);
            assert_eq!(*i.user, WHO);
            assert_eq!(n, 1);
            assert!(matches!(d, Descriptor::Spot));
            assert_eq!(i.order.lots, Some(7));
            assert_eq!(token, if i.order.bid { 10 } else { 20 });
            assert_eq!(
                *i.flag,
                u8::from(s.header[0] == 1 && matches!(i.extra, Extras::Present(_)))
            );
            s.header[5] += 1;
            (Default::default(), response(s.header[4]))
        }
    };
}
ordinary!(ordinary_w, Wide, u128);
ordinary!(ordinary_s, Short, u128);
ordinary!(ordinary_wp, Wide, ());
ordinary!(ordinary_sp, Short, ());
#[test]
fn layout() {
    assert_eq!(
        (size_of::<Order>(), size_of::<Extras>(), size_of::<Reply>()),
        (72, 96, 112)
    );
    assert_eq!(
        (
            offset_of!(Order, market),
            offset_of!(Order, bid),
            offset_of!(Order, client)
        ),
        (40, 48, 50)
    );
    assert_eq!(
        (offset_of!(Normal, user), offset_of!(Normal, flag)),
        (168, 176)
    );
    assert_eq!(
        (
            offset_of!(Special, base),
            offset_of!(Special, quote),
            offset_of!(Special, need),
            offset_of!(Special, user)
        ),
        (168, 176, 184, 192)
    );
    assert_eq!(
        (
            offset_of!(Wide, pairs),
            offset_of!(Wide, enabled),
            offset_of!(Wide, restricted),
            offset_of!(Short, restricted)
        ),
        (144, 0x7bc, 0x16e8, 0xb78)
    );
    assert_eq!(
        (offset_of!((u128, Reply), 1), offset_of!(((), Reply), 1)),
        (16, 0)
    );
}
fn run<const G: usize>(route: fn(&Order, User, Extras, &mut State<G>) -> Reply) {
    for bid in [true, false] {
        for kind in 0..3 {
            for plan in 0..3 {
                for reply in 0..3 {
                    REPORTS.set(0);
                    let mut s = state();
                    s.header[0] = plan;
                    s.header[4] = reply;
                    let extras = match kind {
                        0 => Extras::Absent,
                        1 => Extras::Other(3),
                        _ => Extras::Present(Payload {
                            orders: vec![sample(false)],
                            rows: Some(vec![[0; 32]]),
                            rest: [0; 6],
                        }),
                    };
                    let out = route(&sample(bid), WHO, extras, &mut s);
                    let special = plan == 2 && kind == 2;
                    let reset = special && reply == 0;
                    assert_eq!(s.header[1], 1);
                    assert_eq!(s.header[2], u64::from(kind == 2));
                    assert_eq!(s.header[3], special as u64);
                    assert_eq!(s.header[5], (!special) as u64);
                    assert_eq!(s.enabled, !reset);
                    assert_eq!(s.restricted[0], reset as u64);
                    assert_eq!(REPORTS.get(), reset as u8);
                    match (reset, reply, out) {
                        (true, 0, Some(Err(Failure::Borrow(12))))
                        | (false, 0, None)
                        | (false, 1, Some(Err(Failure::Borrow(29)))) => {}
                        (false, 2, Some(Ok(v))) => assert_eq!(v, [91]),
                        _ => panic!("wrong reply"),
                    }
                }
            }
        }
    }
}
#[test]
fn matrix() {
    run(wide);
    run(short);
    run(wide_plain);
    run(short_plain);
}
#[test]
#[should_panic(expected = "index out of bounds")]
fn end_index() {
    let mut o = sample(false);
    o.market = 1;
    wide(&o, WHO, Extras::Absent, &mut state());
}
