// SPDX-License-Identifier: MIT
// Synthetic providers for --test only. Record entries in execution order.
use std::cell::RefCell;
thread_local! {
    static CALLS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
}
fn enter(op: &'static str) {
    CALLS.with(|c| c.borrow_mut().push(op))
}
fn expect(steps: &[&str]) {
    assert_eq!(CALLS.take(), steps)
}
const USER: User = [0x7a; 20];
const MISSING: u64 = 0;
const EMPTY: u64 = 2;
const OWNED: u64 = 3;
const FAILED: u64 = 0;
const ZERO: u64 = 1;
const ONE: u64 = 2;
const CHANGE: u64 = 3;
const RAW_FLAG: u64 = 4;

fn state(extra: u64, plan: u64, reply: u64, mask: u64) -> State {
    let mut s = State {
        opaque: [0; 18],
        pairs: vec![[[11, 12], [13, 14]], [[21, 22], [23, 24]]],
        body: [0; 0x7bc - 168],
        enabled: true,
        gap: [0; RESTRICTED - 0x7bd],
        restricted: BTreeMap::new(),
    };
    s.opaque[..4].copy_from_slice(&[extra, plan, reply, mask]);
    s
}
fn order(side: bool, market: usize) -> Order {
    Row {
        size: Some(1),
        attr_head: M::new(2),
        attr_tail: M::new(7),
        action: 0,
        meta: M::uninit(),
        price: 99,
        market,
        side,
        flag: 1,
        client: 0,
        id: M::uninit(),
    }
}
fn extra(n: u64) -> Extra {
    match n {
        MISSING => Extra::Absent,
        1 => Extra::Other(17),
        EMPTY | OWNED => Extra::Present(Inputs {
            rows: if n == EMPTY {
                vec![]
            } else {
                vec![order(false, 0)]
            },
            other: (n == OWNED).then(|| vec![[9; 4]; 2]),
            tail: M::uninit(),
        }),
        _ => unreachable!(),
    }
}
fn check_extra(e: &Extra, s: &State) {
    let kind = match e {
        Extra::Absent => MISSING,
        Extra::Other(n) => {
            assert_eq!(*n, 17);
            1
        }
        Extra::Present(p) if p.rows.is_empty() => {
            assert!(p.other.is_none());
            EMPTY
        }
        Extra::Present(p) => {
            assert_eq!(p.rows.len(), 1);
            assert_eq!(p.other.as_deref(), Some([[9; 4]; 2].as_slice()));
            OWNED
        }
    };
    assert_eq!(kind, s.opaque[0]);
}
unsafe fn prior(u: User, o: &Order, e: &Extra, s: &mut State) {
    enter("pre");
    check_extra(e, s);
    assert_eq!(u, USER);
    assert_eq!(o.price, 99);
    s.opaque[4] = o.side as u64;
}
unsafe fn borrow(o: &Order, u: User, s: &mut State) -> Plan {
    enter("plan");
    assert_eq!(u, USER);
    assert_eq!(o.price, 99);
    assert!(s.opaque[0] >= EMPTY);
    match s.opaque[1] {
        FAILED => Err(0xab),
        RAW_FLAG => Ok(Err(0xa5)),
        ZERO | ONE => Ok(Err((s.opaque[1] - 1) as u8)),
        CHANGE => {
            let m = s.opaque[3];
            let p = Row {
                size: (m & 1 != 0).then_some(PlannedLots(u64::MAX)),
                attr_head: M::new(17),
                attr_tail: M::new(18),
                action: if m & 2 != 0 { 2 } else { 1 },
                meta: M::new([23; 6]),
                price: 19,
                market: 20,
                side: 1,
                flag: 3,
                client: if m & 4 != 0 { 1 } else { 0 },
                id: M::new([24; 16]),
            };
            Ok(Ok((p, 100, u64::MAX, 101)))
        }
        _ => unreachable!(),
    }
}
fn receipt() -> Receipt {
    Receipt {
        events: vec![Event([9; 81])],
        opaque: M::uninit(),
    }
}
unsafe fn drop_event(e: &mut Event) {
    enter("drop");
    assert_eq!(e.0[0], 9)
}
unsafe fn place(s: &mut State, op: &mut dyn FnMut(&mut State) -> Attempt) -> Attempt {
    enter("adjust");
    op(s)
}
unsafe fn apply_borrow(
    e: Extra,
    b: u64,
    q: u64,
    r: Replacement,
    u: User,
    n: u64,
    s: &mut State,
) -> Attempt {
    enter("replacement");
    check_extra(&e, s);
    assert_eq!((u, b, q, n), (USER, 100, u64::MAX, 101));
    let m = s.opaque[3];
    assert_eq!(r.size, (m & 1 != 0).then_some(u64::MAX));
    assert_eq!((r.price, r.market, r.side, r.flag), (19, 20, 1, 3));
    // Providers initialize these fields for every synthetic plan. Only
    // inspect details and the client identifier on their active arms.
    assert_eq!(
        (r.attr_head.assume_init(), r.attr_tail.assume_init()),
        (17, 18)
    );
    assert_eq!(r.action, if m & 2 != 0 { 2 } else { 1 });
    if r.action == 2 {
        assert_eq!(r.meta.assume_init(), [23; 6])
    }
    assert_eq!(r.client, (m & 4 != 0) as u8);
    if r.client == 1 {
        assert_eq!(r.id.assume_init(), [24; 16])
    }
    match s.opaque[2] {
        0x1a3 => Err([0, 1, 12, 255][m as usize % 4]),
        0x1a2 => Ok(Ok(receipt())),
        0xf1 => Ok(Err(Failure::Borrow(77))),
        _ => unreachable!(),
    }
}
#[cfg(separate)]
unsafe fn guard(_: &mut State, who: &Who, r: Attempt, _: Loc) -> Feedback {
    enter("reset");
    assert!(matches!(who, Who::User(USER)));
    let (tag, code) = match r {
        Err(n) => (0x1a3, n),
        Ok(Ok(_)) => (0x1a2, 44),
        Ok(Err(Failure::Borrow(n))) => (0xf1, n),
        _ => unreachable!(),
    };
    Feedback {
        tag,
        cause: M::new(code),
        tail: M::new([0x72; 109]),
    }
}
#[cfg(not(separate))]
unsafe fn report(code: u8, _: Loc) {
    enter("report");
    assert_eq!(code, 9)
}
unsafe fn ordinary(
    s: &mut State,
    u: User,
    tag: u64,
    t: u64,
    d: Descriptor,
    op: &mut dyn FnMut(&mut State) -> Reply,
    _: Loc,
) -> Outer {
    enter("ordinary");
    assert!(matches!(d, Descriptor::Spot));
    assert_eq!((u, tag), (USER, 1));
    assert_eq!(t, 22 - s.opaque[4]);
    #[cfg(prefixed)]
    if s.opaque[2] == 0x186 {
        #[cfg(separate)]
        return Err(Reply {
            tag: 0x186,
            cause: M::new(68),
            tail: M::new([34; 109]),
        });
        #[cfg(not(separate))]
        return Err(Failure::Rejected);
    }
    Ok(op(s))
}
unsafe fn apply_order(o: Order, u: User, e: Extra, s: &mut State, flag: u8) -> Reply {
    enter("original");
    check_extra(&e, s);
    assert_eq!(u, USER);
    assert_eq!(
        (o.size, o.price, o.market, o.side as u64),
        (Some(1), 99, 1, s.opaque[4])
    );
    if s.opaque[1] == RAW_FLAG {
        assert_eq!(flag, 0xa5);
    } else {
        assert_eq!(flag, (s.opaque[0] >= EMPTY && s.opaque[1] == ONE) as u8);
    }
    #[cfg(separate)]
    return Reply {
        tag: 0x1a3,
        cause: M::new(33),
        tail: M::new([22; 109]),
    };
    #[cfg(not(separate))]
    return Err(Failure::Borrow(33));
}

#[test]
fn ordinary_flags_sides_and_extra_ownership() {
    for e in MISSING..=OWNED {
        for side in [false, true] {
            for p in FAILED..=ONE {
                let mut s = state(e, p, 0, 0);
                let r = unsafe { routing::route(order(side, 1), USER, extra(e), &mut s) };
                #[cfg(separate)]
                assert_eq!(
                    (r.tag, unsafe { r.cause.assume_init() }, unsafe {
                        r.tail.assume_init()
                    }),
                    (0x1a3, 33, [22; 109])
                );
                #[cfg(not(separate))]
                assert!(matches!(r, Err(Failure::Borrow(33))));
                assert!(s.enabled && s.restricted.is_empty());
                if e >= EMPTY {
                    expect(&["pre", "plan", "ordinary", "original"])
                } else {
                    expect(&["pre", "ordinary", "original"])
                }
            }
        }
    }
}
#[test]
fn flag_is_one_byte_in_the_consumer() {
    // Synthetic stress input. The observed planner itself writes only 0 and 1.
    let mut s = state(OWNED, RAW_FLAG, 0, 0);
    let _ = unsafe { routing::route(order(false, 1), USER, extra(OWNED), &mut s) };
    expect(&["pre", "plan", "ordinary", "original"]);
}
#[test]
fn ordinary_bounds_stop_before_dispatch() {
    for i in [2, usize::MAX] {
        for e in [MISSING, OWNED] {
            let mut s = state(e, ONE, 0, 0);
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
                routing::route(order(true, i), USER, extra(e), &mut s)
            }));
            assert!(r.is_err());
            if e == MISSING {
                expect(&["pre"])
            } else {
                expect(&["pre", "plan"])
            }
        }
    }
}
#[cfg(prefixed)]
#[test]
fn outer_error_projects_payload_without_invoking_order() {
    let mut s = state(OWNED, ONE, 0x186, 0);
    let r = unsafe { routing::route(order(false, 1), USER, extra(OWNED), &mut s) };
    #[cfg(separate)]
    assert_eq!(
        (r.tag, unsafe { r.cause.assume_init() }, unsafe {
            r.tail.assume_init()
        }),
        (0x186, 68, [34; 109])
    );
    #[cfg(not(separate))]
    assert!(matches!(r, Err(Failure::Rejected)));
    expect(&["pre", "plan", "ordinary"]);
}
#[test]
fn replacement_fields_remap_and_ownership() {
    for m in 0..8 {
        for tag in [0x1a3, 0x1a2, 0xf1] {
            let mut s = state(OWNED, CHANGE, tag, m);
            s.restricted.insert([12; 20], ());
            for _ in 0..2 {
                let r =
                    unsafe { routing::route(order(true, usize::MAX), USER, extra(OWNED), &mut s) };
                let mut calls = vec!["pre", "plan", "adjust", "replacement"];
                #[cfg(separate)]
                {
                    calls.push("reset");
                    assert_eq!(r.tag, if tag == 0x1a3 { 0xf1 } else { tag as u16 });
                    assert_eq!(
                        unsafe { r.cause.assume_init() },
                        match tag {
                            0x1a3 => 12,
                            0xf1 => 77,
                            _ => 44,
                        }
                    );
                    if tag != 0x1a3 {
                        assert_eq!(unsafe { r.tail.assume_init() }, [0x72; 109])
                    }
                }
                #[cfg(not(separate))]
                {
                    match tag {
                        0x1a3 => {
                            assert!(matches!(r, Err(Failure::Borrow(12))));
                            calls.push("report")
                        }
                        0xf1 => assert!(matches!(r, Err(Failure::Borrow(77)))),
                        _ => assert!(r.is_ok()),
                    }
                    assert_eq!(s.enabled, tag != 0x1a3);
                    assert_eq!(s.restricted.contains_key(&USER), tag == 0x1a3);
                    assert!(s.restricted.contains_key(&[12; 20]));
                    assert_eq!(s.restricted.len(), 1 + (tag == 0x1a3) as usize);
                    drop(r);
                }
                if tag == 0x1a2 {
                    calls.push("drop")
                }
                expect(&calls);
            }
        }
    }
}
