#[inline(always)]
fn pick<T, S>(p: (T, S)) -> T {
    p.0
}
#[inline(always)]
fn prefix<T, S>(p: (T, S, T)) -> (T, S) {
    (p.0, p.1)
}
use rate::lock_id::LockId;
#[inline(never)]
fn work<T>(v: T) {
    std::hint::black_box(v);
    if std::thread::panicking() {
        panic!()
    };
}
#[inline(never)]
fn ret<T, R: Default>(v: T) -> R {
    std::hint::black_box(v);
    if std::thread::panicking() {
        panic!()
    };
    std::hint::black_box(R::default())
}
#[inline(always)]
#[track_caller]
pub fn scope<R>(id: &LockId, run: impl FnOnce() -> R, allowed: bool) -> R {
    id.worker_scope(run, allowed, || {
        rayon_core::current_thread_index().is_some()
    })
}
#[inline(never)]
#[track_caller]
pub fn drive(id: &LockId, x: &[u64; 2], s: String, v: &[u64; 3], a: bool) {
    use std::hint::black_box;
    let block = black_box((x, v, x));
    black_box(scope(
        id,
        #[inline(never)]
        move || ret::<_, [u64; 4]>(block),
        a,
    ));
    black_box(scope(
        id,
        #[inline(never)]
        move || ret::<_, [u64; 4]>((x, v)),
        a,
    ));
    black_box(scope(
        id,
        #[inline(never)]
        move || ret::<_, u32>(block),
        a,
    ));
    black_box(scope(
        id,
        #[inline(never)]
        move || ret::<_, u64>(block),
        a,
    ));
    black_box(scope(
        id,
        #[inline(never)]
        move || ret::<_, u64>((x, v)),
        a,
    ));
    black_box(scope(
        id,
        #[inline(never)]
        move || ret::<_, u32>((x, v)),
        a,
    ));

    black_box(scope(id, move || ret::<_, u32>(pick((x, v))), a));
    black_box(scope(id, move || ret::<_, (u64, f64)>(prefix(block)), a));
    let owned = black_box((s, x, v));
    black_box(scope(
        id,
        #[inline(never)]
        move || ret::<_, [u64; 4]>(owned),
        a,
    ));
    scope(
        id,
        #[inline(never)]
        move || work(block),
        a,
    );
    scope(
        id,
        #[inline(never)]
        move || work((x, v)),
        a,
    );
}

#[inline(never)]
#[track_caller]
pub fn forward(id: &LockId, x: &[u64; 2], v: &[u64; 3]) -> bool {
    let loc = std::panic::Location::caller();
    let site = rate::lock_id::CodeLocation {
        fln: loc.file(),
        line: loc.line(),
    };
    let site = &site;
    scope(
        id,
        move || {
            work(pick((id, (x, v, site))));
            false
        },
        false,
    )
}
fn dispatch(id: &LockId, x: &[u64; 2], s: String, v: &[u64; 3], allow: bool, alt: bool) {
    if alt {
        std::hint::black_box(forward(id, x, v));
    } else {
        std::hint::black_box(forward(id, x, v));
    }
    if alt {
        drive(id, x, s, v, allow)
    } else {
        drive(id, x, s, v, allow)
    }
}
fn main() {
    rate::retain_vec();
    rate::retain();
    std::hint::black_box(dispatch as *const ());
    use std::{collections::BTreeMap, hint::black_box};
    black_box(BTreeMap::<[u64; 1], String>::insert as *const ());
    black_box(BTreeMap::<[u64; 1], String>::remove::<[u64; 1]> as *const ());
    black_box(BTreeMap::<[u64; 2], String>::insert as *const ());
    black_box(BTreeMap::<[u64; 2], String>::remove::<[u64; 2]> as *const ());
}
