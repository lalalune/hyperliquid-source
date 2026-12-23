use super::*;
use std::mem::offset_of;

pub(super) fn fallback(_: &First, token: usize) -> u8 {
    if token == 9 { 255 } else { 0 }
}
// Capture the request without performing a fee calculation.
pub(super) fn spot_quote(out: &mut Quote, t: &u64, r: &Request) {
    assert_eq!(*t, 17);
    assert_eq!(r.n, u64::MAX);
    assert_eq!(r.user, [0x41; 20]);
    assert!(r.cross);
    assert!(!r.rates.settle);
    assert_eq!(r.mode, 3);
    assert_eq!(r.rates.scale, 0.25);
    assert_eq!(r.builder, Some(&45));
    let mut capture = [0; 17];
    capture[0] = r.rates.pricing as u64;
    capture[1] = r.rates.factor.is_some() as u64;
    capture[2] = r.rates.factor.unwrap_or_default().to_bits();
    out.write(capture);
}
fn state(token: usize) -> State {
    State(
        [0; 2],
        Meta {
            spots: vec![[token, 42, 0, 0]],
            skip: [0; 6],
            a: First::new(),
            reserved: [0; 0x90 - size_of::<First>()],
            b: Second::new(),
            more: [0; 0xe0 - size_of::<Second>()],
            scale: 0.25,
            class_pad: [0; 0x128],
            classes: Default::default(),
        },
    )
}
fn row(factor: f64) -> Row {
    Row {
        prefix: [0; 14],
        factor,
        tail: [0; 3],
    }
}
fn check(s: &State, pricing: u64, factor: Option<f64>) {
    let mut out = std::mem::MaybeUninit::new([u64::MAX; 17]);
    project(
        &mut out,
        s,
        Input {
            builder: Some(&45),
            index: 0,
            n: u64::MAX,
            tracker: &17,
            user: [0x41; 20],
            mode: 3,
            cross: true,
            settle: false,
        },
    );
    // Initialized on entry and the test observer always writes the full array.
    let result = unsafe { out.assume_init() };
    assert_eq!(
        &result[..3],
        &[
            pricing,
            factor.is_some() as u64,
            factor.unwrap_or_default().to_bits()
        ]
    );
}
#[test]
fn layout() {
    assert_eq!(offset_of!(Meta, a), 0x48);
    assert_eq!(offset_of!(Meta, b), 0xd8);
    assert_eq!(offset_of!(Meta, scale), 0x1b8);
    assert_eq!(offset_of!(Meta, classes), 0x2e8);
    assert_eq!(offset_of!(Row, factor), 0x70);
    assert_eq!(size_of::<Row>(), 144);
    assert_eq!(size_of::<(usize, bool)>(), 16);
    assert_eq!(
        [
            offset_of!(Request, rates),
            offset_of!(Request, n),
            offset_of!(Request, builder),
            offset_of!(Request, user),
            offset_of!(Request, cross),
            offset_of!(Request, mode)
        ],
        [0, 32, 40, 48, 68, 69]
    );
}
#[test]
fn missing_and_singletons() {
    let mut s = state(9);
    check(&s, 2, None);
    s.1.a.insert(8, 17);
    s.1.b.insert(17, row(0.0));
    check(&s, 2, None);
    s.1.a = First::from([(9, 18)]);
    check(&s, 2, None);
    s.1.a = First::from([(9, 17)]);
    check(&s, 2, Some(0.0));
}
#[test]
fn two_maps() {
    let mut s = state(42);
    for i in 0..64 {
        s.1.a.insert(i, 100 + i);
        s.1.b.insert(100 + i, row(i as f64));
    }
    check(&s, 0, Some(42.0));
    s.1.b.swap_remove(&142);
    check(&s, 0, None);
    s.1.a.swap_remove(&42);
    check(&s, 0, None);
}
#[test]
fn class_priority() {
    let mut s = state(9);
    s.1.classes = map::L1Map::Small([(4, true), (9, false)].into());
    check(&s, 1, None);
    s.1.classes = map::L1Map::Large([(9, false)].into());
    s.1.a.insert(9, 3);
    let value = f64::from_bits(0x7ff8000000000012);
    s.1.b.insert(3, row(value));
    check(&s, 1, Some(value));
}
#[test]
#[should_panic(expected = "index out of bounds")]
fn empty_pairs() {
    let mut s = state(7);
    s.1.spots.clear();
    check(&s, 0, None);
}
