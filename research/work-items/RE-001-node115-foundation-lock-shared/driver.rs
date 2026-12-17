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

    let arc = Arc::new(s);
    #[cfg(not(slice))]
    let large = Arc::new(rate::Large::default());
    #[cfg(slice)]
    let large = arc.clone();
    let shared = black_box((x, large, v));
    scope(
        id,
        #[inline(never)]
        move || work(shared),
        a,
    );
    let shared = black_box((x, v, arc.clone()));
    scope(
        id,
        #[inline(never)]
        move || work(shared),
        a,
    );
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
    std::hint::black_box(call_store as *const ());
    std::hint::black_box(dispatch as *const ());
    use std::{collections::BTreeMap, hint::black_box};
    black_box(BTreeMap::<[u64; 1], String>::insert as *const ());
    black_box(BTreeMap::<[u64; 1], String>::remove::<[u64; 1]> as *const ());
    black_box(BTreeMap::<[u64; 2], String>::insert as *const ());
    black_box(BTreeMap::<[u64; 2], String>::remove::<[u64; 2]> as *const ());
}

#[inline(always)]
fn prefix_arc<A, B, C>(p: (A, B, C)) -> (A, B) {
    (p.0, p.1)
}

use std::sync::Arc;
#[repr(C)]
pub struct Slot {
    data: [u64; 2],
    id: LockId,
}
#[inline(never)]
fn replace(slot: &Slot, next: Arc<rate::Compact>) -> Arc<rate::Compact> {
    std::hint::black_box(slot);
    if std::thread::panicking() {
        panic!()
    }
    std::hint::black_box(next)
}
#[inline(never)]
#[track_caller]
pub fn store(slot: &Slot, value: rate::Compact) {
    let next = Arc::new(value);
    let loc = std::panic::Location::caller();
    let site = rate::lock_id::CodeLocation {
        fln: loc.file(),
        line: loc.line(),
    };
    let site = &site;
    let old = scope(
        &slot.id,
        move || {
            let (slot, next) = prefix_arc((slot, next, site));
            replace(slot, next)
        },
        false,
    );
    drop(old);
}
fn call_store(slot: &Slot, value: rate::Compact, either: bool) {
    if either {
        store(slot, value)
    } else {
        store(slot, value)
    }
}
