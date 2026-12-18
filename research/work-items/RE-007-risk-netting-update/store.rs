#![allow(dead_code)]
#[path = "../../../research/work-items/RE-004-i3908-perp-and-spot-meta-wave2/assets_wave2.rs"]
mod assets;
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod map;
#[path = "../../../research/work-items/RE-007-risk-netting-update/update.rs"]
mod update;
pub use assets::{Leverage, PerpMeta, margin_table_tier_lookup};
use map::{Entry, L1Map};
use update::Position;
#[repr(C)]
pub struct Book {
    positions: L1Map<usize, Position>,
    tail: [u64; 5],
}
#[repr(C)]
pub struct Context {
    key: [u8; 20],
    notify: Option<std::ptr::NonNull<u64>>,
}
#[repr(C)]
pub struct Args<'a> {
    price: &'a u64,
    delta: &'a i64,
    floor: &'a i64,
    cap: &'a u64,
}
#[cfg(not(test))]
unsafe extern "Rust" {
    fn resize(
        asset: usize,
        old: i64,
        new: i64,
        tail: &mut [u64; 5],
        other: usize,
        ctx: &mut Context,
    );
    fn publish(sink: std::ptr::NonNull<u64>, key: &[u8; 20], asset: usize, divisor: u32);
}
fn initial(asset: usize, state: &PerpMeta) -> Position {
    let (mode, divisor, acc) = match assets::perp_default_leverage_420adb0(asset, state) {
        Leverage::Cross(q) => (0, q, 0),
        Leverage::Isolated { leverage, raw_usd } => (1, leverage, raw_usd),
    };
    let info = if asset / 10000 == state.pdi {
        state.universe.get(asset % 10000)
    } else {
        None
    };
    Position {
        mode,
        divisor,
        acc,
        size: 0,
        opaque: 0,
        mark: 0,
        clear: 0,
        rest: [0, info.unwrap().margin_table_id as u64],
    }
}

pub fn position_slot(book: &mut Book, asset: usize) -> Entry<'_, usize, Position> {
    book.positions.entry(asset)
}

pub unsafe fn store(
    book: &mut Book,
    asset: usize,
    state: &PerpMeta,
    other: usize,
    ctx: &mut Context,
    cash: &mut i64,
    args: &Args,
) {
    let (row, size, divisor) = match book.positions.entry(asset) {
        Entry::Occupied(e) => {
            let p = e.into_mut();
            let s = p.size;
            let d = p.divisor;
            (p, s, d)
        }
        Entry::Vacant(e) => {
            let value = initial(asset, state);
            let inserted = match e {
                map::VacantEntry::Large(v) => map::OccupiedEntry::Large(v.insert_entry(value)),
                map::VacantEntry::Small { map, idx, key } => {
                    map.insert(idx, (key, value));
                    map::OccupiedEntry::Small { map, idx }
                }
            };
            (inserted.into_mut(), 0, 0)
        }
    };
    let mut tmp = *row;
    let result = unsafe {
        update::update(
            &mut tmp,
            *args.price,
            *args.delta,
            *cash,
            *args.floor,
            *args.cap,
        )
    };
    let success = if unsafe { result.tag } == 2 {
        None
    } else {
        Some(unsafe { result.full })
    }
    .unwrap();
    // Only a successful result can have a first word other than 2.
    // A synthetic successful mode 2 is rejected here just like the target.
    *row = success.position;
    *cash = success.balance;
    let current = row.divisor;
    unsafe { resize(asset, size, row.size, &mut book.tail, other, ctx) };
    if let Some(sink) = ctx.notify {
        if divisor == 0 || divisor != current {
            let key = ctx.key;
            unsafe { publish(sink, &key, asset, current) }
        }
    }
}

#[cfg(test)]
use checks::{publish, resize};
#[cfg(test)]
mod checks {
    use super::*;
    use assets::{Map, MarginMode, PerpAssetInfo};
    use std::cell::RefCell;
    use std::mem::{offset_of, size_of};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::ptr::NonNull;

    #[derive(Debug, PartialEq)]
    enum Event {
        Resize(i64, i64),
        Publish(u32),
    }
    thread_local! {static EVENTS: RefCell<Vec<Event>>=const{RefCell::new(Vec::new())};}
    pub(super) unsafe fn resize(
        asset: usize,
        old: i64,
        new: i64,
        _tail: &mut [u64; 5],
        other: usize,
        _ctx: &mut Context,
    ) {
        assert_eq!((asset, other), (0, 7));
        EVENTS.with_borrow_mut(|v| v.push(Event::Resize(old, new)));
    }
    pub(super) unsafe fn publish(_sink: NonNull<u64>, key: &[u8; 20], asset: usize, divisor: u32) {
        assert_eq!((*key, asset), ([11; 20], 0));
        EVENTS.with_borrow_mut(|v| v.push(Event::Publish(divisor)));
    }
    #[unsafe(no_mangle)]
    #[track_caller]
    fn report(_: u8) {
        panic!("unexpected report")
    }
    fn state() -> PerpMeta {
        PerpMeta {
            universe: vec![PerpAssetInfo {
                pad00: [0; 24],
                margin_table_id: 12,
                margin_mode: MarginMode::Normal,
                sz_decimals: 0,
                pad1e: [0; 2],
            }],
            pad18: [0; 3],
            margin_tables: Map::Small(Default::default()),
            pdi: 0,
            default_deduction: 0,
        }
    }
    fn run(b: &mut Book, cash: &mut i64, price: u64, delta: i64, notify: bool) -> bool {
        let mut sink = 0;
        let mut ctx = Context {
            key: [11; 20],
            notify: notify.then(|| NonNull::from(&mut sink)),
        };
        let args = Args {
            price: &price,
            delta: &delta,
            floor: &0,
            cap: &3,
        };
        catch_unwind(AssertUnwindSafe(|| unsafe {
            store(b, 0, &state(), 7, &mut ctx, cash, &args)
        }))
        .is_ok()
    }
    fn book(n: usize) -> Book {
        let mut b = Book {
            positions: L1Map::new(),
            tail: [0; 5],
        };
        for key in 1..=n {
            b.positions.insert(key, initial(0, &state()));
        }
        b
    }
    #[test]
    fn layout() {
        assert_eq!(size_of::<Position>(), 64);
        assert_eq!(size_of::<(usize, Position)>(), 72);
        assert_eq!(offset_of!(Book, tail), 32);
        assert_eq!(size_of::<Book>(), 72);
        assert_eq!(offset_of!(Context, notify), 24);
        assert_eq!(size_of::<Args>(), 32);
    }
    #[test]
    fn reject_after_insert_or_hit() {
        for n in [0, 63, 64, 65] {
            let mut b = book(n);
            let mut cash = 99;
            assert!(!run(&mut b, &mut cash, u64::MAX, 2, true));
            assert_eq!(b.positions.is_large(), n >= 64);
            assert_eq!(b.positions.get(&0), Some(&initial(0, &state())));
            let p = b.positions.get_mut(&0).unwrap();
            p.mark = 91;
            p.clear = 92;
            p.size = 1;
            let before = *p;
            assert!(!run(&mut b, &mut cash, i64::MAX as u64, -2, true));
            assert_eq!(b.positions.get(&0), Some(&before));
            assert_eq!(cash, 99);
            assert!(EVENTS.take().is_empty());
        }
    }
    #[test]
    fn publish_after_resize() {
        use Event::*;
        for n in [0, 63, 64, 65] {
            let mut b = book(n);
            let mut cash = 99;
            assert!(run(&mut b, &mut cash, 3, 2, true));
            assert_eq!(cash, 93);
            assert_eq!(EVENTS.take(), [Resize(0, 2), Publish(3)]);
            let p = b.positions.get(&0).unwrap();
            assert_eq!((p.size, p.rest), (2, [0, 12]));
            assert!(run(&mut b, &mut cash, 3, 0, true));
            assert_eq!(EVENTS.take(), [Resize(2, 2)]);
            b.positions.get_mut(&0).unwrap().divisor = 0;
            assert!(run(&mut b, &mut cash, 3, -2, true));
            assert_eq!(EVENTS.take(), [Resize(2, 0), Publish(0)]);
            assert_eq!(cash, 99);
            assert!(run(&mut b, &mut cash, 3, -1, false));
            assert_eq!(EVENTS.take(), [Resize(0, -1)]);
        }
    }
}
