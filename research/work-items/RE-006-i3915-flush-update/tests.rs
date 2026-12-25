use super::*;
use std::cell::RefCell;
use std::mem::offset_of;
thread_local! {
    static TRACE: RefCell<Vec<&'static str>>=const {RefCell::new(vec![])};
}
fn mark(s: &'static str) {
    TRACE.with_borrow_mut(|v| v.push(s))
}
pub(super) unsafe fn status(book: &[u8; 16], idx: u64) -> u8 {
    assert_eq!(idx, 777);
    mark("status");
    book[0]
}
pub(super) unsafe fn adjust(
    _: &mut [u8; 16],
    flag: u8,
    side: u8,
    fill: &mut Fill<31>,
    _: &mut [u8; 0x3c2],
) {
    mark("adjust");
    assert_eq!(flag, 51);
    // Deliberate disturbance distinguishes saved keys from later field reads.
    fill.sides[usize::from(side != 0)].user = [0xff; 20];
    fill.fields.index = 999;
    fill.fields.price = if fill.fields.price == 0 { 123 } else { 0 };
}
impl<const W: usize, const S: usize> Venue<W> for [u8; S] {
    fn duplicate(&self, p: &Participant<W>) -> Participant<W> {
        mark("copy");
        let mut x = p.clone();
        x.opaque[0] = 999;
        x
    }
    fn update(&mut self, x: &Fill<W>, s: u8, h: &mut [u8; 0x3c2]) {
        mark("update");
        assert_eq!(s, self[1]);
        assert_eq!(x.fields.index, if self[0] == 0 { u64::MAX } else { 123 });
        assert_eq!(x.fields.price, if self[0] == 0 { 777 } else { 999 });
        assert_eq!(x.fields.payload, [23; 37]);
        assert!(x.sides.iter().all(|p| p.opaque[0] == 999));
        h[0] += 1;
    }
    fn query(&self, i: u64, k: &Key) -> Pair {
        mark("query");
        assert_eq!(*k, if self[1] == 0 { [11; 20] } else { [12; 20] });
        (i, 41)
    }
    fn finish(&mut self, s: u8, f: &mut Fill<W>) {
        mark("finish");
        assert_eq!(s, self[1]);
        assert_eq!(f.sides[0].opaque[0], 0);
        f.fields.index = 44;
    }
}
fn participant<const W: usize>(first: u64, key: u8) -> Participant<W> {
    Participant {
        first,
        opaque: [0; W],
        user: [key; 20],
        tail: [0; 20],
    }
}
fn sample<const W: usize>(price: u64, side: u8, first: u64) -> Pending<W> {
    Pending(
        Fill {
            sides: [participant(first, 11), participant(2, 12)],
            fields: Fields {
                index: 777,
                price,
                payload: [23; 37],
            },
        },
        Meta {
            word: 111,
            before: [1, 2],
            side,
            rest: [42; 33],
        },
    )
}
#[test]
fn layout() {
    assert_eq!(offset_of!(Participant<30>, user), 248);
    assert_eq!(offset_of!(Participant<31>, user), 256);
    assert_eq!(size_of::<Participant<30>>(), 288);
    assert_eq!(size_of::<Participant<31>>(), 296);
    assert_eq!(size_of::<Fill<30>>(), 632);
    assert_eq!(size_of::<Fill<31>>(), 648);
    assert_eq!(size_of::<Ready<30>>(), 696);
    assert_eq!(size_of::<Ready<31>>(), 712);
    assert_eq!(offset_of!(Low, flag), 0xb9a);
    assert_eq!(offset_of!(High, flag), 0x170a);
}
fn state<const N: usize>(status: u8, side: u8) -> State<N> {
    let mut s = State {
        start: [0; 128],
        spot: [0; 16],
        spot_view: [0; 16],
        gap: [0; N],
        dexes: vec![[0; 0x510]; 2],
        shared: [0; 0x3c2],
        flag: 51,
    };
    s.spot[0] = status;
    s.spot[1] = side;
    s.dexes[1][1] = side;
    s
}
fn check<const W: usize>(
    result: Ready<W>,
    price: u64,
    status: u8,
    first: u64,
    side: u8,
    count: u8,
) {
    let mut expected = vec![];
    let changed = W == 31 && status != 0;
    if W == 31 {
        expected.push("status");
    }
    if changed {
        expected.push("adjust");
    }
    let copies = (price != 0) != changed;
    if copies {
        expected.extend(["copy", "copy"]);
    }
    let update = copies && first != 2;
    if update {
        expected.push("update");
    }
    expected.extend(["query", "finish"]);
    TRACE.with_borrow_mut(|v| assert_eq!(std::mem::take(v), expected));
    assert_eq!(count, u8::from(update));
    assert_eq!(result.0.fields.index, 44);
    assert_eq!(result.1, (if changed { 999 } else { 777 }, 41));
    assert_eq!(
        (result.2.word, result.2.before, result.2.side, result.2.rest),
        (111, [1, 2], side, [42; 33])
    );
}
#[test]
fn paths() {
    let mut n = 0;
    for side in [0, 1, 255] {
        for first in [0, 1, 2] {
            for price in [0, u64::MAX] {
                macro_rules! exercise {
                    ($p:ident,$s:ident) => {
                        let mut base = state(0, side);
                        let r = $p(&mut base, 1, sample(price, side, first));
                        check(r, price, 0, first, side, base.shared[0]);
                        n += 1;
                        for status in [0, 1, 2] {
                            let mut base = state(status, side);
                            let r = $s(&mut base, sample(price, side, first));
                            check(r, price, status, first, side, base.shared[0]);
                            n += 1;
                        }
                    };
                }
                exercise!(perp_low, spot_low);
                exercise!(perp_high, spot_high);
            }
        }
    }
    assert_eq!(n, 144);
}
