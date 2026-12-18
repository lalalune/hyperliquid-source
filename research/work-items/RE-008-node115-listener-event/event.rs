//! RE-008 #3926. Compile-only probe of the 64-byte listener message drop.
use messages::{Address, Bytes, Header, L1Map, Outbound, Row, Signature, Status, Tc};
use std::hint::black_box;
use std::mem::ManuallyDrop;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// The delivery loop calls a distinct destructor before dropping Vec<Row>.
// Keep that call boundary while actually releasing the header.
#[repr(transparent)]
struct Payload(ManuallyDrop<Header>);

impl Drop for Payload {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: the field is initialized and this is its only release.
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}

#[repr(C)]
struct Delivery(Payload, Vec<Row>, [u64; 4]);

enum Event {
    Send(Box<Outbound>),
    Bytes(Bytes),
    Commit(Vec<Delivery>, [u64; 5]),
    Tick([u64; 6]),
}

const _: () = {
    assert!(size_of::<Header>() == 376);
    assert!(size_of::<Outbound>() == 400);
    assert!(size_of::<Delivery>() == 432);
    assert!(size_of::<Row>() == 40);
    assert!(size_of::<Event>() == 64);
    assert!(size_of::<Option<Event>>() == 64);
};

#[inline(never)]
fn use_values<T>(first: T, second: T, slot: &mut Option<T>) {
    drop(first);
    *slot = None;
    drop(second);
}

#[inline(never)]
fn foreach<K, V>(map: L1Map<K, V>, f: fn(K, V)) {
    match map {
        L1Map::Small(ring) => ring.into_iter().for_each(|(k, v)| f(k, v)),
        L1Map::Large(tree) => tree.into_iter().for_each(|(k, v)| f(k, v)),
    }
}

#[no_mangle]
pub fn roots() {
    black_box(use_values::<Event> as fn(_, _, _));
    black_box(use_values::<Header> as fn(_, _, _));
    black_box(use_values::<Vec<Row>> as fn(_, _, _));
    black_box(use_values::<Status> as fn(_, _, _));
    black_box(use_values::<Tc> as fn(_, _, _));
    black_box(foreach::<Address, Signature> as fn(_, _));
}
