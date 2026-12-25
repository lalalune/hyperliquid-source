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
pub fn drive(id: &LockId, x: &[u64; 2], _s: String, v: &[u64; 3], a: bool) {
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
    chans::vec(id, x, a);
    chans::job(id, x, a);
    chans::batch(id, x, a);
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

/// The scopes whose environment owns something. Types are stand-ins with the layout and the drops that #115 shows.
pub mod chans {
    use super::*;
    use rate::lock_id::Shared;
    use std::hint::black_box;
    use std::sync::Arc;

    pub struct Item([u64; 3]);
    impl Drop for Item {
        #[inline(never)]
        fn drop(&mut self) {
            work(&self.0)
        }
    }

    /// 0x4f122c0 and 0x4f152a0: a Vec of 24-byte elements with a drop out of line; the result is returned in memory.
    #[inline(never)]
    #[track_caller]
    pub fn vec(id: &LockId, x: &[u64; 2], a: bool) {
        let items: Vec<Item> = black_box(Vec::new());
        let y = black_box([0u64; 4]);
        let env = (items, x, &y, x);
        black_box(scope(id, #[inline(never)] move || ret::<_, [u64; 16]>(env), a));
    }

    type Job<'a> = (&'a u64, Arc<Shared>, String, u64);

    /// 0x4f18bd0: an optional job; the capacity of its String marks None.
    #[inline(never)]
    #[track_caller]
    pub fn job(id: &LockId, x: &[u64; 2], a: bool) {
        let job: Option<Job> = black_box(None);
        let y = black_box([0u64; 4]);
        let env = (job, x, &y);
        scope(id, #[inline(never)] move || work(env), a);
    }

    pub struct Other(u64);
    impl Drop for Other {
        #[inline(never)]
        fn drop(&mut self) {
            work(&self.0)
        }
    }

    /// 0x4f23720: rows of 40 bytes, or another value with a drop out of line (a BTreeMap in #115).
    #[inline(never)]
    #[track_caller]
    pub fn batch(id: &LockId, x: &[u64; 2], a: bool) {
        let rows: Result<Vec<[u64; 5]>, Other> = black_box(Ok(Vec::new()));
        let y = black_box([0u64; 4]);
        let env = (x, &y, rows);
        scope(id, #[inline(never)] move || work(env), a);
    }
}
