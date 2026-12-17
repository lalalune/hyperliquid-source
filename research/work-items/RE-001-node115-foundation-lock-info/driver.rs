#![forbid(unsafe_code)]
#![allow(dead_code)]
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

    let captured = black_box((None::<Option<String>>, s, [0u64; 2], x, v));
    scope(
        id,
        #[inline(never)]
        move || work(captured),
        a,
    );
    let captured = black_box((Vec::<Row>::new(), x, v));
    scope(
        id,
        #[inline(never)]
        move || work(captured),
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
    assert_eq!(std::mem::size_of::<Row>(), 120);
    rate::retain_vec();
    rate::retain();
    std::hint::black_box(dispatch as *const ());
    use std::{collections::BTreeMap, hint::black_box};
    black_box(BTreeMap::<[u64; 1], String>::insert as *const ());
    black_box(BTreeMap::<[u64; 1], String>::remove::<[u64; 1]> as *const ());
    black_box(BTreeMap::<[u64; 2], String>::insert as *const ());
    black_box(BTreeMap::<[u64; 2], String>::remove::<[u64; 2]> as *const ());
}

#[repr(u32)]
enum Side {
    A,
    B,
    More(std::collections::BTreeSet<[u8; 20]>),
}
struct Row {
    name: String,
    side: Side,
    tail: [u64; 8],
}
#[test]
fn ownership_layouts() {
    type Capture = (
        Option<Option<String>>,
        String,
        [u64; 2],
        &'static [u64; 2],
        &'static [u64; 3],
    );
    assert_eq!(size_of::<Capture>(), 80);
    assert_eq!(std::mem::offset_of!(Capture, 1), 0);
    assert_eq!(std::mem::offset_of!(Capture, 0), 24);
    assert_eq!(size_of::<Row>(), 120);
    assert_eq!(size_of::<(Vec<Row>, &[u64; 2], &[u64; 3])>(), 40);
}

#[test]
fn nested_buffer_and_vector_unwind() {
    use std::panic::catch_unwind;
    let mut id = LockId::new(String::from("info"));
    id.deadlock_detection = true;
    for field in [
        None,
        Some(None),
        Some(Some(String::new())),
        Some(Some(String::from("value"))),
    ] {
        for text in [String::new(), String::from("owned")] {
            let owned = (field.clone(), text, [0u64; 2], &[1u64; 2], &[2u64; 3]);
            let rows = vec![
                Row {
                    name: String::new(),
                    side: Side::A,
                    tail: [0; 8],
                },
                Row {
                    name: String::from("b"),
                    side: Side::B,
                    tail: [0; 8],
                },
                Row {
                    name: String::from("tree"),
                    side: Side::More([[1; 20]].into()),
                    tail: [0; 8],
                },
            ];
            let outcome = catch_unwind(|| {
                id.worker_scope(move || drop((owned, rows)), false, || panic!("query"))
            });
            assert_eq!(outcome.unwrap_err().downcast_ref::<&str>(), Some(&"query"));
            assert!(LockId::held_locks().is_empty());
        }
    }
}
