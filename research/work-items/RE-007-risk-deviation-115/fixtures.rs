// SPDX-License-Identifier: MIT
//! Offline observations from probe calls with synthetic keys, prices and times.
//! All helpers are local test doubles. Never link against the captured node.
use books::*;
use std::cell::RefCell;
use std::mem::{offset_of, size_of, MaybeUninit};
use std::num::NonZeroU32;

struct Case {
    policy: Policy,
    key: Key,
    times: (Stamp, Stamp),
    delta: (i64, i32),
    calls: String,
}
thread_local! {
    static STATE: RefCell<Option<Case>> = const { RefCell::new(None) };
}
fn check<T>(event: char, f: impl FnOnce(&Case) -> T) -> T {
    STATE.with_borrow_mut(|state| {
        let s = state.as_mut().unwrap();
        s.calls.push(event);
        f(s)
    })
}

#[no_mangle]
fn config(_: &PolicyMap, key: Key) -> Policy {
    check('P', |s| {
        assert!(s.key == key);
        s.policy
    })
}
#[no_mangle]
fn resolve(meta: &Meta, id: u32) -> Resolution<'_> {
    assert_eq!(id, 37);
    check('M', |_| ());
    Resolution([0; 2], &meta.1)
}
#[no_mangle]
fn external_discard(error: &mut Error) {
    check('D', |s| {
        let Key::Perp(index, _) = s.key else {
            unreachable!()
        };
        assert_eq!((error.tag, error.index), (100, index));
    });
}
#[no_mangle]
fn external_clear(_: &mut TrackerMap, key: &Key) -> Removed {
    check('C', |s| assert!(s.key == *key));
    MaybeUninit::uninit()
}
#[no_mangle]
fn external_entry(map: &mut TrackerMap, key: Key) -> Entry {
    check('E', |s| assert!(s.key == key));
    // The opaque entry is local to the test. Only its first word is used.
    let mut words = [0; 6];
    words[0] = map[0];
    MaybeUninit::new(words)
}
#[no_mangle]
unsafe fn external_ensure(entry: Entry) -> *mut Tracker {
    check('T', |_| ());
    std::ptr::with_exposed_provenance_mut(entry.assume_init()[0] as usize)
}
#[no_mangle]
fn elapsed(now: &Stamp, first: &Stamp) -> (i64, i32) {
    check('S', |s| {
        assert_eq!((*now, *first), s.times);
        s.delta
    })
}

fn storage<K: Copy + Ord, V>(tree: bool, key: K, item: Option<V>) -> Map<K, V> {
    let rows = item.map(|value| (key, value)).into_iter();
    if tree {
        Map::Tree(rows.collect())
    } else {
        Map::Small(rows.collect())
    }
}

const BAD: usize = 10_003;
const NOW: Stamp = Stamp(NonZeroU32::new(17).unwrap(), 2, 3);
const THEN: Stamp = Stamp(NonZeroU32::new(16).unwrap(), 1, 4);
const SPECIAL: Key = Key::Special(Special::NativePx);
const fn perp(i: usize) -> Key {
    Key::Perp(i, OracleKind::Mark)
}

pub fn exercise(
    evaluate: unsafe fn(&mut Oracle, Request<'_>) -> Option<(bool, u8)>,
    update: unsafe fn(&mut TrackerMap, u8, &Stamp, &mut Key, Option<i64>, &Meta) -> u8,
) {
    assert_eq!((size_of::<Entry>(), size_of::<Tracker>()), (48, 32));
    assert_eq!(
        (offset_of!(Tracker, first), offset_of!(Tracker, last)),
        (8, 20)
    );
    assert_eq!(size_of::<Option<Stamp>>(), 12);
    assert_eq!(
        (size_of::<Key>(), size_of::<Value>(), size_of::<Asset>()),
        (16, 56, 32)
    );
    assert_eq!(
        (
            offset_of!(Value, price),
            offset_of!(Asset, 1),
            offset_of!(Tier, leverage)
        ),
        (48, 24, 24)
    );
    assert_eq!((offset_of!(Oracle, 2), offset_of!(Oracle, 3)), (64, 120));
    assert_eq!(
        (
            size_of::<Policy>(),
            offset_of!(Policy, 2),
            offset_of!(Policy, 3)
        ),
        (24, 16, 17)
    );
    assert_eq!(
        (
            offset_of!(Request<'_>, 3),
            offset_of!(Request<'_>, 4),
            offset_of!(Request<'_>, 5),
            offset_of!(Request<'_>, 6)
        ),
        (40, 48, 56, 68)
    );
    assert_eq!((offset_of!(Error, tag), offset_of!(Error, index)), (0, 8));

    let limit = 10_000_000_000_000_i64;
    let mut checks = 0usize;
    let mut counts = [0usize; 3];
    let meta = Meta(vec![], Map::Tree(Default::default()));
    // Values given here are outcomes of the UCOMISD/JBE and CMPL/JE
    // sequence. Treat (whole, nanos) as a normalized difference at the ABI.
    for (whole, nanos, duration_limit, passes) in [
        (0, 0, 10., false),
        (10, 0, 10., false),
        (10, 1, 10., true),
        (9, 999_999_999, 10., false),
        (-1, 999_999_999, 0., false),
        (-1, 1, -1., true),
        (0, 1, 0., true),
        (1, 0, f64::NAN, false),
        (1, 0, f64::INFINITY, false),
        (0, 0, -0., false),
    ] {
        for (which, flag, exempt) in [
            (perp(125), 2, true),
            (perp(135), 2, true),
            (perp(125), 1, false),
            (perp(124), 2, false),
            (perp(134), 2, false),
            (perp(136), 2, false),
            (perp(10_125), 2, false),
            (SPECIAL, 2, false),
        ] {
            for (amount, level) in [
                (None, 2),
                (Some(limit), 1),
                (Some(limit + 1), 2),
                (Some(i64::MIN), 1),
                (Some(i64::MAX), 2),
                (Some(-1), 1),
            ] {
                for existing in [None, Some(THEN)] {
                    if existing.is_none() && (whole, nanos) != (0, 0) {
                        continue;
                    }
                    let mut tracker = Tracker {
                        limit: duration_limit,
                        first: existing,
                        last: Some(THEN),
                    };
                    let mut map = [0; 4];
                    map[0] = std::ptr::from_mut(&mut tracker).expose_provenance() as u64;
                    let mut key = which;
                    STATE.set(Some(Case {
                        policy: Policy(0, 0., Mode::Active, true, false),
                        key,
                        times: (NOW, existing.unwrap_or(NOW)),
                        delta: (whole, nanos),
                        calls: String::new(),
                    }));
                    let got = unsafe { update(&mut map, flag, &NOW, &mut key, amount, &meta) };
                    let expected = if passes && !exempt { level } else { 0 };
                    assert_eq!(got, expected);
                    assert_eq!(tracker.first, existing.or(Some(NOW)));
                    assert_eq!(tracker.last, Some(NOW));
                    assert_eq!(STATE.take().unwrap().calls, "ETS");
                    counts[got as usize] += 1;
                    checks += 1;
                }
            }
        }
    }
    println!("tracker cases {checks} code counts {counts:?}");
    // Irregular and missing inputs, strict 0.25 boundary, as well as the
    // 0.05 vs 1/3 distinction. Expected calls derive from the ELF branches.
    let mut decisions = [0usize; 4];
    for (key, leverage, tolerance, old, new, floor_call, clears) in [
        (perp(10_000), Some(4), 0., Some(100), 125, "M", false),
        (perp(10_000), Some(4), 0., Some(125), 100, "M", false),
        (perp(10_000), Some(4), 0., Some(100), 124, "M", true),
        (
            perp(0),
            Some(4),
            f64::from_bits(0.25f64.to_bits() + 1),
            Some(100),
            125,
            "M",
            true,
        ),
        (perp(0), Some(4), f64::NAN, Some(100), 124, "M", true),
        (perp(0), None, 0., Some(100), 125, "M", true),
        (perp(0), Some(0), 0., Some(1), u64::MAX, "M", true),
        (perp(BAD), None, f64::NAN, Some(100), 104, "D", true),
        (perp(BAD), None, 0., Some(100), 105, "D", false),
        (
            perp(usize::MAX),
            None,
            0.,
            Some(u64::MAX - 1),
            u64::MAX,
            "D",
            true,
        ),
        (SPECIAL, None, 0., Some(1 << 53), (1 << 53) + 1, "", false),
        (SPECIAL, None, f64::NAN, Some(100), 100, "", false),
        (SPECIAL, None, 0.25, Some(100), 124, "", true),
        (SPECIAL, None, 1., None, 100, "", false),
        (SPECIAL, None, 1., Some(0), 100, "", false),
        (SPECIAL, None, 1., Some(100), 0, "", false),
    ] {
        for (mode, enabled, active) in [
            (Mode::Active, true, Some(true)),
            (Mode::Active, false, Some(false)),
            (Mode::Passive, true, Some(false)),
            (Mode::Disabled, true, None),
        ] {
            for (amount, severe) in [(None, true), (Some(limit + 1), true), (Some(limit), false)] {
                for prices_tree in [false, true] {
                    for tier_tree in [false, true] {
                        let mut tracker = Tracker {
                            limit: 10.,
                            first: Some(THEN),
                            last: None,
                        };
                        let mut map = [0; 4];
                        map[0] = std::ptr::from_mut(&mut tracker).expose_provenance() as u64;
                        let prices = storage(
                            prices_tree,
                            key,
                            old.map(|price| Value {
                                unknown: [0; 6],
                                price,
                            }),
                        );
                        let mut oracle = Oracle(prices, [0; 4], [0; 7], map);
                        let meta = Meta(
                            vec![Asset([0; 3], 37, 0)],
                            storage(
                                tier_tree,
                                0,
                                leverage.map(|leverage| Tier {
                                    unknown: [0; 3],
                                    leverage,
                                    tail: [0; 7],
                                }),
                            ),
                        );
                        let request = Request(amount, key, 0, &meta, new, NOW, 0);
                        STATE.set(Some(Case {
                            policy: Policy(0, tolerance, mode, enabled, false),
                            key,
                            times: (NOW, THEN),
                            delta: (10, 1),
                            calls: String::new(),
                        }));
                        let actual = unsafe { evaluate(&mut oracle, request) };
                        let (answer, events, bucket) = match active {
                            None => (None, "P".into(), 0),
                            Some(_) if clears => (None, format!("P{floor_call}C"), 1),
                            Some(a) => {
                                let alert = a && severe;
                                (
                                    Some((a, if alert { 8 } else { 12 })),
                                    format!("P{floor_call}ETS"),
                                    if alert { 2 } else { 3 },
                                )
                            }
                        };
                        assert_eq!(answer, actual);
                        assert_eq!(STATE.take().unwrap().calls, events);
                        assert_eq!(tracker.last, if bucket >= 2 { Some(NOW) } else { None });
                        decisions[bucket] += 1;
                    }
                }
            }
        }
    }
    println!(
        "evaluation cases {} disabled clear alert other {decisions:?}",
        decisions.iter().sum::<usize>()
    );
}
