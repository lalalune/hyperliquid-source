// SPDX-License-Identifier: MIT
//! Offline callee models for exercising the rebuilt Rust body, never the capture.
use books::*;
use std::{cell::RefCell, mem::MaybeUninit, num::NonZeroU32, panic::Location};

#[derive(Default)]
struct Fixture {
    policy: (u8, bool, f64),
    current: Option<Result<u64, u16>>,
    selector: u8,
    events: String,
    elapsed: (i64, i32),
    expected: Option<(Stamp, Stamp)>,
}

thread_local! {
    static CASE: RefCell<Fixture> = RefCell::new(Fixture::default());
}

#[no_mangle]
fn current(which: Special, proposed: f64) -> Current {
    CASE.with_borrow_mut(|c| {
        assert_eq!(which as u8, c.selector);
        assert_eq!(proposed, 1.25);
        c.events.push('P');
        let (tag, price) = match c.current.unwrap() {
            Ok(value) => (418, MaybeUninit::new(value)),
            Err(tag) => (tag, MaybeUninit::uninit()),
        };
        Current {
            tag,
            price,
            opaque: MaybeUninit::uninit(),
        }
    })
}

#[no_mangle]
fn external_discard(result: &mut Current) {
    CASE.with_borrow_mut(|c| {
        assert_eq!(Err(result.tag), c.current.unwrap());
        c.events.push('D');
    })
}

fn key(tag: u8, selector: Special, event: char) {
    CASE.with_borrow_mut(|c| {
        assert_eq!((tag, selector as u8), (0, c.selector));
        c.events.push(event);
    })
}

#[no_mangle]
fn config(_: &PolicyMap, k: PolicyKey) -> Policy {
    key(k.0, k.1, 'C');
    let (mode, enabled, tolerance) = CASE.with_borrow(|c| c.policy);
    Policy {
        other: MaybeUninit::uninit(),
        tolerance,
        mode,
        enabled,
        extra: MaybeUninit::uninit(),
    }
}

#[no_mangle]
fn external_clear(_: &mut TrackerMap, k: &ClearKey) -> Removed {
    key(k.0, k.1, 'R');
    Removed::uninit()
}

#[no_mangle]
fn external_entry(map: &mut TrackerMap, k: EntryKey) -> Entry {
    key(k.0, k.1, 'E');
    let mut handle = [0; 9];
    handle[0] = map[0];
    Entry::new(handle)
}

#[no_mangle]
unsafe fn external_ensure(entry: Entry) -> *mut Tracker {
    CASE.with_borrow_mut(|c| c.events.push('T'));
    std::ptr::with_exposed_provenance_mut(entry.assume_init()[0] as usize)
}

#[no_mangle]
fn elapsed(now: &Stamp, first: &Stamp) -> (i64, i32) {
    CASE.with_borrow_mut(|c| {
        assert_eq!(c.expected, Some((*now, *first)));
        c.events.push('S');
        c.elapsed
    })
}

#[track_caller]
#[no_mangle]
fn alert(code: u8) {
    assert_eq!(code, 8);
    let site = Location::caller();
    assert_eq!(
        (site.file(), site.line(), site.column()),
        ("l1/src/clearinghouse/oracle/reference_oracle.rs", 211, 25)
    );
    CASE.with_borrow_mut(|c| c.events.push('A'));
}

pub type Check = unsafe fn(&mut Oracle, &Stamp, u8, Special, f64, f64, *const u8) -> bool;

fn prices(which: Special, stored: Option<u64>, tree: bool) -> Prices {
    use std::collections::{BTreeMap, VecDeque};
    let value = |price| Value {
        unknown: [0; 6],
        price,
    };
    let mut rows = BTreeMap::new();
    for s in [Special::UsdtUsdcPx, Special::NativePx] {
        let price = if s == which { stored } else { Some(537) };
        if let Some(price) = price {
            rows.insert(Key::Special(s), value(price));
        }
    }
    if tree {
        for id in 0..16 {
            rows.insert(Key::Perp(id, OracleKind::Spot), value(id as u64));
        }
        Map::Tree(rows)
    } else {
        let mut queue = VecDeque::with_capacity(3);
        queue.push_back((Key::Perp(0, OracleKind::Spot), value(0)));
        for row in rows.into_iter().rev() {
            queue.push_front(row);
        }
        assert!(!queue.as_slices().1.is_empty());
        Map::Small(queue)
    }
}

pub fn exercise(check: Check) {
    // Expected clears come from the unsigned conversion and strict branch at
    // 0x366facf. In particular, nearby integers round to the same binary64.
    let above = f64::from_bits(0.25f64.to_bits() + 1);
    let below = f64::from_bits(0.25f64.to_bits() - 1);
    let cases = [
        (Some(4), Ok(5), above, true),
        (Some(5), Ok(4), 0.25, false),
        (Some(4), Ok(5), below, false),
        (Some(1), Ok(1), f64::NAN, false),
        (Some(1), Ok(1), -1., false),
        (Some(1), Ok(1), -0., false),
        (Some(1), Ok(1), f64::from_bits(1), true),
        (Some(1), Ok(u64::MAX), f64::INFINITY, true),
        (Some(u64::MAX), Ok(1 << 63), 1., false),
        (Some(1 << 53), Ok((1 << 53) + 1), 1e-20, true),
        (Some(0), Ok(5), f64::INFINITY, false),
        (None, Ok(1), 1., false),
        (Some(1), Err(173), 1., false),
        (Some(1), Err(176), 1., false),
    ];
    // An elapsed double equal to the limit or unordered cannot alert.
    // First column indicates an empty first timestamp before the update.
    let times = [
        (true, (0, 0), 10., false),
        (true, (0, 0), -1., true),
        (false, (-1, 999_999_999), -0.5e-9, true),
        (false, (-1, 999_999_999), 0., false),
        (false, (0, 1), 0., true),
        (false, (5, 0), 5., false),
        (false, (5, 1), 5., true),
        (false, (6, 0), f64::NAN, false),
        (false, (6, 0), f64::INFINITY, false),
    ];
    let now = Stamp(NonZeroU32::new(0x35).unwrap(), 10, 8);
    let past = Stamp(NonZeroU32::new(0x25).unwrap(), 1, 5);
    let mut counts = [0usize; 5];
    for (mode, enabled) in [(0, true), (0, false), (1, true), (1, false), (2, true)] {
        for which in [Special::UsdtUsdcPx, Special::NativePx] {
            for tree in [false, true] {
                for (stored, current, tolerance, clear) in cases {
                    for (new, elapsed, limit, expired) in times {
                        let initial = (!new).then_some(past);
                        let mut tracker = Tracker {
                            limit,
                            first: initial,
                            last: initial,
                        };
                        let mut oracle = Oracle {
                            prices: prices(which, stored, tree),
                            unknown: MaybeUninit::uninit(),
                            policy: [0; 7],
                            trackers: [0; 4],
                        };
                        // The fixture map stores a live test pointer only. It
                        // has no dependency on the target's map internals.
                        oracle.trackers[0] = (&raw mut tracker).expose_provenance() as u64;
                        CASE.set(Fixture {
                            policy: (mode, enabled, tolerance),
                            current: Some(current),
                            selector: which as u8,
                            events: String::new(),
                            elapsed,
                            expected: Some((now, initial.unwrap_or(now))),
                        });
                        let flag = unsafe {
                            check(&mut oracle, &now, 0, which, 1.25, 0., std::ptr::null())
                        };
                        let mut events = if current.is_err() { "PDC" } else { "PC" }.to_owned();
                        let update = mode < 2 && !clear;
                        let active = update && mode == 0 && enabled;
                        counts[0] += 1;
                        if mode == 2 {
                            counts[1] += 1;
                        } else if clear {
                            events.push('R');
                            counts[2] += 1;
                        } else {
                            events.push_str("ETS");
                            counts[3] += 1;
                            if active && expired {
                                events.push('A');
                                counts[4] += 1;
                            }
                        }
                        assert_eq!(flag, active, "return flag");
                        CASE.with_borrow(|c| assert_eq!(c.events, events, "call trace"));
                        assert_eq!(
                            tracker.first,
                            if update {
                                initial.or(Some(now))
                            } else {
                                initial
                            }
                        );
                        assert_eq!(tracker.last, if update { Some(now) } else { initial });
                        assert_eq!(tracker.limit.to_bits(), limit.to_bits());
                    }
                }
            }
        }
    }
    println!(
        "cases={} disabled={} cleared={} updated={} alerts={}",
        counts[0], counts[1], counts[2], counts[3], counts[4]
    );
}
