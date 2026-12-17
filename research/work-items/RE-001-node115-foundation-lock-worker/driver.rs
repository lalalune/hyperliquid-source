use rate::lock_id::LockId;
use std::hint::black_box;

#[inline(always)]
#[track_caller]
fn scope<R>(id: &LockId, run: impl FnOnce() -> R, allowed: bool) -> R {
    id.worker_scope(run, allowed, || {
        rayon_core::current_thread_index().is_some()
    })
}

// The closure has seven pointer fields, the output six machine words.
#[inline(never)]
fn drive(id: &LockId, x: &[u64; 2], v: &[u64; 3], allow: bool) {
    let args = black_box((x, v, x, v, x, v, x));
    black_box(scope(
        id,
        #[inline(never)]
        move || {
            assert_ne!(args.0[0], 0);
            black_box(args);
            black_box([0usize; 6])
        },
        allow,
    ));
    black_box(scope(
        id,
        #[inline(never)]
        move || {
            assert_ne!(args.0[0], 0);
            (false, black_box(args.0[1]))
        },
        allow,
    ));
}
fn main() {
    rate::retain_vec();
    rate::retain();
    black_box(drive as *const ());
}
