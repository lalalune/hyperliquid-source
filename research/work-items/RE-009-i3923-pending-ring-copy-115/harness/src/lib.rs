//! RE-009 #3923. Offline probe for the pending timer callbacks. MIT.
//! Field names and unobserved payload words are model assumptions.
use chrono::NaiveDateTime as Time;
use std::mem::ManuallyDrop;
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
enum Map<K> {
    Small(VecDeque<(K, Value)>),
    Large(BTreeMap<K, Value>),
}
type Key = [u8; 32];
type Addr = [u8; 20];
// Distinct key types prevent Rust from sharing all map drop code.
// The named domain types and payload internals remain unverified.
struct Value([u64; 9]);
struct User(Addr);
struct Selection {
    digest: Key,
    by_key: Map<Key>,
    retained: Map<Addr>,
}
#[repr(C)]
struct Row(u64, Payload);
enum Rows {
    Small(vec_deque::IntoIter<(Key, Value)>),
    Large(btree_map::IntoIter<Key, Value>),
}
#[repr(C)]
struct Inputs<'a>(Rows, &'a [usize; 12], &'a usize);
#[repr(C)]
struct State<'a> {
    now: &'a Time,
    history: &'a mut [usize; 9],
    ready: &'a mut Vec<Row>,
    delay: &'a f64,
    registry: &'a [usize; 12],
    count: &'a mut usize,
    budget: &'a usize,
}
// Force only. The process-argument initializer is an unresolved boundary.
mod args {
    unsafe extern "Rust" {
        fn init_args() -> [u64; 3];
    }
    static ARGS: std::sync::LazyLock<[u64; 3]> =
        std::sync::LazyLock::new(|| unsafe { init_args() });
    pub fn touch() {
        std::sync::LazyLock::force(&ARGS);
    }
}
// Opaque callees. The three wrappers preserve direct Rust call boundaries.
unsafe extern "Rust" {
    safe fn external_quorum(hist: &mut [usize; 9], k: u64) -> Option<Selection>;
    safe fn external_remap(i: Inputs) -> Vec<(User, Value)>;
    safe fn external_collect(v: Vec<(User, Value)>) -> Map<User>;
}

#[inline(never)]
fn get_quorum(hist: &mut [usize; 9], k: u64) -> Option<Selection> {
    external_quorum(hist, k)
}
#[inline(never)]
fn remap(i: Inputs) -> Vec<(User, Value)> {
    external_remap(i)
}
#[inline(never)]
fn collect(v: Vec<(User, Value)>) -> Map<User> {
    external_collect(v)
}
#[inline(always)]
fn advance(t: &Time, seconds: f64) -> Time {
    support::add_seconds(t, seconds)
}
#[inline(always)]
fn keep(s: &mut State, k: &u64, t: &mut Time) -> bool {
    let key = *k;
    if *s.now >= advance(t, *s.delay) {
        let Some(selected) = get_quorum(s.history, key) else {
            return false;
        };
        let Selection { by_key, digest, retained } = selected;
        args::touch();
        let h = s.registry[11];
        let rows = into_rows(by_key);
        let converted = collect(remap(Inputs(rows, s.registry, &h)));
        append(s.ready, Row(key, Payload { digest: hop(digest), converted, retained }));
        false
    } else if *s.now >= advance(t, 60.) && *s.count < *s.budget {
        *s.count += 1;
        false
    } else {
        true
    }
}
/// One extra by-value move. It decides the order of the copies LLVM sees.
#[inline(always)]
fn hop<T>(value: T) -> T {
    ManuallyDrop::into_inner(ManuallyDrop::new(value))
}
fn into_rows(m: Map<Key>) -> Rows {
    match hop(m) {
        Map::Small(v) => Rows::Small(v.into_iter()),
        Map::Large(b) => Rows::Large(b.into_iter()),
    }
}
#[unsafe(no_mangle)]
fn ring(s: &mut State, p: &mut (u64, Time)) -> bool {
    keep(s, &p.0, &mut p.1)
}
#[unsafe(no_mangle)]
fn tree(m: &mut BTreeMap<u64, Time>, mut s: State) {
    m.retain(move |k, t| keep(&mut s, k, t))
}

unsafe extern "Rust" {
    fn grow_one(v: &mut Vec<Row>);
}
#[inline(always)]
fn append(v: &mut Vec<Row>, r: Row) {
    let len = v.len();
    // The native growth slot must reserve one additional element while
    // preserving length, contents and alignment on successful return.
    if len == v.capacity() {
        unsafe { grow_one(v) }
    }
    // The capacity invariant for a non-ZST now guarantees len+1 fits.
    unsafe {
        v.as_mut_ptr().add(len).write(r);
        v.set_len(len.unchecked_add(1));
    }
}

struct Payload {
    digest: Key,
    converted: Map<User>,
    retained: Map<Addr>,
}

const _: () = {
    assert!(size_of::<Row>() == 104 && align_of::<Row>() == 8);
    assert!(size_of::<Option<Selection>>() == 96);
    assert!(std::mem::offset_of!(Selection, by_key) == 0);
    assert!(std::mem::offset_of!(Selection, retained) == 32);
    assert!(std::mem::offset_of!(Selection, digest) == 64);
    assert!(std::mem::offset_of!(Payload, converted) == 0);
    assert!(std::mem::offset_of!(Payload, retained) == 32);
    assert!(std::mem::offset_of!(Payload, digest) == 64);
};

// Make both owning iterator specializations addressable. Without this use,
// the optimizer folds dying_next into BTreeMap::drop in the small probe.
#[unsafe(no_mangle)]
fn entries() {
    use std::hint::black_box;
    black_box(std::ptr::drop_in_place::<BTreeMap<User, Value>> as *const ());
    black_box(btree_map::IntoIter::<Addr, Value>::next as *const ());
    black_box(btree_map::IntoIter::<Key, Value>::next as *const ());
}

// Keep payload destruction out of line, as in the second ring set.
#[cfg(feature = "payload_drop")]
#[unsafe(no_mangle)]
fn payload_destructor() -> unsafe fn(*mut Payload) {
    std::ptr::drop_in_place::<Payload>
}
