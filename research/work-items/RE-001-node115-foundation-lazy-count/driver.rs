use rate::lock_id::LockId;
use std::hint::black_box;

#[inline(never)]
#[track_caller]
fn scope(id: &LockId, args: (&u64, &u64, &LockId), allow: bool) -> (u64, u64) {
    id.track_admitted(
        #[inline(never)]
        move || {
            assert_ne!(*args.0, 0);
            let value = black_box(args);
            (0, black_box(*value.1))
        },
        allow,
        || rayon_core::current_thread_index().is_some(),
    )
}

fn main() {
    rate::retain();
    rate::retain_vec();
    black_box(scope as *const ());
}
