// Test-only observers. No captured code runs or links.
use std::cell::{Cell, RefCell};
thread_local! {
    static FAIL: Cell<u8>=const{Cell::new(0)};
    static DROPS: RefCell<Vec<u8>>=const{RefCell::new(Vec::new())};
}
fn phase(n: u8) {
    if FAIL.get() == n {
        panic!("phase {n}");
    }
}
fn dropped(id: u8) {
    DROPS.with_borrow_mut(|t| t.push(id))
}
fn buffer() -> Storage<Row> {
    let mut v = ManuallyDrop::new(vec![[0u64; 4]; 2]);
    Storage(
        v.capacity() as isize,
        MaybeUninit::new(v.as_mut_ptr()),
        MaybeUninit::new(v.len()),
    )
}
fn participant(id: u8) -> Side {
    let tag = if id % 2 == 0 { 2 } else { 1 };
    Side {
        first: Flag::A,
        prefix: [0; 6 - DELTA / 8],
        tag,
        skipped: [0; 36],
        inner: if tag == 2 {
            MaybeUninit::uninit()
        } else {
            MaybeUninit::new(buffer())
        },
        rest: [0; 72],
        outer: ManuallyDrop::new(buffer()),
        body: [0; 40],
        user: [id; 20],
        tail: [0; 20],
    }
}
unsafe fn duplicate(it: &mut std::slice::Iter<'_, Side>) -> Side {
    let id = it.next().unwrap().user[0];
    phase(id);
    participant(10 + id)
}
unsafe fn status(_: &Book, _: u64) -> u8 {
    phase(7);
    2
}
unsafe fn adjust(_: &mut Book, f: u8, s: u8, r: &mut Inline, _: &mut [u8; 0x3c2]) {
    assert_eq!((f, s), (44, 1));
    phase(8);
    r.1 += 1;
}
unsafe fn update(_: &mut Book, v: &Inline, s: u8, _: &mut [u8; 0x3c2]) {
    assert_eq!(
        (v.0[0].user[0], v.0[1].user[0], v.1, v.2, s),
        (11, 12, 71, 6 + u64::from(cfg!(spot)), 1)
    );
    phase(3)
}
unsafe fn query(_: &Book, i: u64, key: &[u8; 20]) -> [u64; 2] {
    assert_eq!(*key, [2; 20]);
    phase(4);
    [i, 98]
}
unsafe fn finish(_: &mut Book, _: u8, r: &mut Inline) {
    phase(5);
    r.1 = 99;
}
unsafe fn discard(_: &mut MaybeUninit<u16>) {}
unsafe fn accept(_: *mut u8, e: Outgoing, _: *mut u8, _: *mut u8, _: *const Vec<Dex>) {
    if let Outgoing::Ready(Enriched(row, pair, _)) = e {
        assert_eq!(pair, [6 + u64::from(cfg!(spot)), 98]);
        assert_eq!(row.1, 99);
        phase(6);
    } else {
        assert!(matches!(e, Outgoing::Single(_)))
    }
}
fn fill(id: u8) -> Inline {
    Inline([participant(id), participant(id + 1)], 6, 71, [0; 37])
}
fn scenario<const N: usize>(fail: u8) {
    let mut s = State::<N> {
        lead: [0; 128],
        spot: [0; 16],
        view: [0; 16],
        gap: [0; N],
        dexes: vec![[0; 0x510]],
        shared: [0; 0x3c2],
        flag: 44,
        tail: 0,
    };
    let mut list = vec![
        Incoming::Pending(Pending(fill(1), Metadata(31, [1; 36]))),
        Incoming::Single(Single(fill(3), [2; 5])),
    ];
    FAIL.set(fail);
    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| flush(&mut list, 0, &mut s)));
    if fail == 0 {
        result.unwrap()
    } else {
        let msg = result.unwrap_err();
        assert_eq!(msg.downcast_ref::<String>(), Some(&format!("phase {fail}")));
    }
    assert_eq!((list.len(), list.capacity()), (0, 0));
    let dropped = DROPS.with_borrow_mut(std::mem::take);
    let expected = match fail {
        1 | 7 | 8 => vec![1, 2, 3, 4],
        2 => vec![11, 1, 2, 3, 4],
        _ => vec![11, 12, 1, 2, 3, 4],
    };
    assert_eq!(dropped, expected);
}
#[test]
fn paths() {
    let size = 712 - 2 * DELTA;
    assert_eq!(size_of::<Incoming>(), size);
    assert_eq!(size_of::<Outgoing>(), size);
    assert_eq!(size_of::<Option<Incoming>>(), size);
    for f in 0..=if cfg!(spot) { 8 } else { 6 } {
        scenario::<0x720>(f);
        scenario::<0x1290>(f);
    }
}
