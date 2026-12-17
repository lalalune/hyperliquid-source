use node115_twap_advance as model;
use std::collections::BTreeMap;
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
    #[no_mangle]
    fn resolve(out: &mut [Pad<u64>; 2], links: &Pad<u64>, base: u64) {
        assert_eq!(base, 0);
        out[0].write(42);
        out[1].write(unsafe { links.assume_init() });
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
    let token = |a, b| Token([Pad::uninit(); 72], a, b, [Pad::uninit(); 270]);
    let mut ctx = Context {
        pairs: vec![
            Pair(0, 1, [Pad::uninit(); 2]),
            Pair(0, 1, [Pad::uninit(); 2]),
        ],
        tokens: vec![token(2, 0), token(9, 5)],
        gap: [Pad::uninit(); 3],
        links: Pad::new(2),
    };
    let mut tracker = Tracker([0; 3], [0; 5]);
    let mut events = Vec::new();
    let mut logical = model::Tracker::default();
    let mut log = Vec::new();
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
    for i in 0..512u64 {
        let side = i % 4;
        ctx.links.write(side);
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
        let pair = i >> 8 & 1;
        run(&ctx, pair, total, price, duration);
        let market = model::detail::wide::Spot {
            pairs: &[[0, 1]; 2],
            decimals: &[[2, 0], [9, 5]],
            links: &BTreeMap::from([(0, 42)]),
            sides: &BTreeMap::from([(
                42,
                match side {
                    0 => [0, 1],
                    1 => [1, 0],
                    _ => [1, 2],
                },
            )]),
        };
        market
            .start_with_event(
                &mut logical,
                &mut log,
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
            )
            .unwrap();
    }
    for mode in 0..3 {
        if mode == 1 {
            ctx.tokens[1].2 = 1;
        }
        if mode == 2 {
            ctx.tokens.clear();
        }
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(
                &ctx,
                if mode == 0 { 2 } else { 0 },
                999,
                1,
                60.
            )))
            .is_err()
        );
    }
    assert_eq!(
        (events.len(), tracker.0[0], tracker.1[0]),
        (
            log.len(),
            logical.queue.len(),
            logical.users[&[8; 20]][&10].total as usize
        )
    );
    assert_eq!(events.len(), 512);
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
    assert_eq!(FREES.load(SeqCst), 2);
    drop(events);
    assert_eq!(FREES.load(SeqCst), 514);
    println!("512 successful starts, 3 rejected replacements, 514 names freed");
}
