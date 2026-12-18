use parking_lot::Mutex;
use std::num::NonZeroU64;

#[repr(C)]
pub struct Context {
    opaque: [u8; 0xb50],
    counter: Mutex<Counter>,
}
#[repr(C)]
struct Counter {
    width: NonZeroU64,
    bucket: u64,
    count: u64,
}
#[repr(C)]
pub struct Output {
    first: Vec<u8>,
    second: Vec<u8>,
    opaque: [u64; 5],
}

#[inline(never)]
fn dispatch(args: (&Context, &Context, &u64, &u8, &&str), mode: u32) -> Output {
    std::hint::black_box((args, mode));
    // Preserve a potentially unwinding call without implementing the lock dispatcher.
    assert!(mode <= 1);
    std::hint::black_box(Output {
        first: Vec::new(),
        second: Vec::new(),
        opaque: [0; 5],
    })
}

#[inline(never)]
pub fn read(ctx: &Context, config: &u64, flag: &u8, label: &str) -> Output {
    let out = {
        let name = label;
        dispatch((ctx, ctx, config, flag, &name), 1)
    };
    update(ctx);
    out
}

#[inline(always)]
fn update(ctx: &Context) {
    let mut counter = ctx.counter.lock();
    let now = chrono::Utc::now()
        .naive_utc()
        .and_utc()
        .timestamp_millis()
        .max(0) as u64;
    let bucket = now / counter.width.get();
    let due = bucket > counter.bucket;
    if due {
        counter.bucket = bucket;
        let decision = BucketDecision {
            name: "slow_abci_engine_read_increment",
            threshold: 0.01,
            secondary: 0.05,
            due,
        };
        decision.run(|| counter.count = 0, || MAP.lock());
    }
    counter.count = counter.count.saturating_add(1);
}

pub fn retain() {
    std::hint::black_box(wrap as *const ());
    std::hint::black_box(prune as *const ());
    std::hint::black_box(reset as *const ());
    std::hint::black_box(dispatch as *const ());
    std::hint::black_box(read as *const ());
}
