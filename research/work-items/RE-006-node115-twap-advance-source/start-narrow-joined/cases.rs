use node115_twap_advance as model;

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
static FREES: AtomicUsize = AtomicUsize::new(0);
mod providers {
    use super::*;
    use std::alloc::{alloc, dealloc, Layout};
    #[no_mangle]
    extern "C" fn allocate(n: usize) -> *mut u8 {
        unsafe { alloc(Layout::array::<u8>(n).unwrap()) }
    }
    #[no_mangle]
    extern "C" fn release(p: *mut u8, n: usize, _: u32) {
        FREES.fetch_add(1, SeqCst);
        unsafe { dealloc(p, Layout::array::<u8>(n).unwrap()) }
    }
}
unsafe fn release(event: &mut Event) {
    if let Event::Started(p) = event {
        std::mem::ManuallyDrop::drop(&mut p.detail);
    }
}
unsafe fn enqueue(heap: &mut [usize; 3], Key(due, user, id): Key) {
    assert_eq!(
        (due.0, due.1, due.2, user, id),
        ((1970 << 13) | 96, 3, 2, [8; 20], 10)
    );
    heap[0] += 1;
}
unsafe fn lookup(users: &mut [usize; 5], user: User) -> Entry {
    assert_eq!(user, [8; 20]);
    Entry(users.as_mut_ptr(), [Pad::uninit(); 7])
}
unsafe fn resolve(entry: &mut Entry) -> *mut usize {
    entry.0
}
unsafe fn insert(map: &mut usize, id: u64, order: &Order) -> Slot<Order> {
    assert_eq!(
        (id, order.filled, order.other, order.counter),
        (10, 0, 0, 1)
    );
    assert_eq!(
        (order.due.0, order.due.1, order.due.2),
        ((1970 << 13) | 96, 3, 2)
    );
    *map = order.params[1] as usize;
    Slot::uninit()
}

#[test]
fn joined_start() {
    let mut ctx = Context {
        rows: vec![Asset {
            name: b"MARKET".to_vec(),
            opaque: [Pad::uninit(); 5],
            decimals: 0,
        }],
        opaque: [Pad::uninit(); 7],
        group: 1,
    };
    let mut tracker = Tracker([0; 3], [0; 5]);
    let mut events = Vec::new();
    let mut logical = model::Tracker::default();
    let mut log = Vec::new();
    let mut frees = 0;
    let mut fails = 0;
    for i in 0..1024u64 {
        let decimals = [0, 6, 7, 255][(i & 3) as usize];
        ctx.rows[0].decimals = decimals;
        let total = [0, 120, u64::MAX, 1 << 53 | 1][(i >> 2 & 3) as usize];
        let price = if i & 16 == 0 { 500 } else { 0 };
        let duration = [
            59.9995,
            59.9994,
            60.,
            f64::INFINITY,
            0.,
            -1.,
            1e24,
            f64::NAN,
        ][(i >> 5 & 7) as usize];
        let pair = [10000, 9999, 10001, 20000][(i >> 8) as usize];
        let market = model::detail::Market {
            group: 1,
            assets: &[model::detail::Asset {
                name: b"MARKET",
                decimals,
            }],
        };
        let expected = model::detail::start_with_event(
            &mut logical,
            &mut log,
            market,
            model::detail::Request {
                asset: pair,
                total,
                duration,
                price,
                flags: [3, 4, 5],
                user: [8; 20],
                id: 10,
                due: model::Moment::new(719168, 3, 2).unwrap(),
                time: [(1970 << 13) | 32, 0, 999999999],
            },
        );
        let before = (
            tracker.0,
            tracker.1,
            events.len(),
            log.len(),
            logical.queue.len(),
        );
        let mut run = |ctx: &Context, pair: u64, total: u64, price: u64, duration: f64| {
            let req = Request {
                params: [pair, total, duration.to_bits(), price, 0x050403],
                context: ctx,
                events: &mut events,
                id: 10,
                time: Time((1970 << 13) | 32, 0, 999999999),
                due: Time((1970 << 13) | 96, 3, 2),
                user: [8; 20],
            };
            start(&mut tracker, req);
        };
        let actual = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run(&ctx, pair, total, price, duration)
        }));
        let valid = if pair == 10000 {
            price == 0 || decimals <= 6
        } else {
            total == 0 && price == 0
        };
        assert_eq!(expected.is_ok(), valid);
        assert_eq!(actual.is_ok(), valid);
        if !valid {
            use model::detail::DetailError::*;
            assert_eq!(
                expected.unwrap_err(),
                if pair == 10000 {
                    PricePrecision
                } else {
                    MissingAsset
                }
            );
            assert_eq!(
                before,
                (
                    tracker.0,
                    tracker.1,
                    events.len(),
                    log.len(),
                    logical.queue.len()
                )
            );
            fails += 1;
        } else {
            assert_eq!(
                (events.len(), tracker.0[0], tracker.1[0]),
                (before.2 + 1, before.0[0] + 1, total as usize)
            );
            assert_eq!(logical.users[&[8; 20]][&10].total, total);
        }
        if pair == 10000 && !valid {
            frees += 1;
        }
        assert_eq!(FREES.load(SeqCst), frees);
    }
    assert_eq!(
        (events.len(), tracker.0[0], tracker.1[0]),
        (
            log.len(),
            logical.queue.len(),
            logical.users[&[8; 20]][&10].total as usize
        )
    );
    assert_eq!((events.len(), fails, frees), (288, 736, 64));
    for (row, expected) in events.iter().zip(&log) {
        let Event::Started(p) = row else { panic!() };
        let d = &p.detail;
        let s = &expected.detail;
        let name = unsafe { std::slice::from_raw_parts(d.name.1, d.name.2) };
        assert_eq!(name, s.name);
        assert_eq!(
            (p.id, p.status, p.user, [p.time.0, p.time.1, p.time.2]),
            (expected.id, expected.status, expected.user, expected.time)
        );
        assert_eq!(
            (d.flags, d.user, d.marker, d.millis, d.minutes),
            (s.flags, s.user, s.marker, 86400999, s.minutes)
        );
        assert_eq!(
            (
                d.total.to_bits(),
                d.price.map(f64::to_bits),
                d.filled,
                d.value
            ),
            (s.total.to_bits(), s.price.map(f64::to_bits), 0., 0.)
        );
    }
    assert_eq!(FREES.load(SeqCst), frees);
    drop(events);
    assert_eq!(FREES.load(SeqCst), 256);
    println!("288 successful starts, 736 rejected replacements, 256 names freed");
}
