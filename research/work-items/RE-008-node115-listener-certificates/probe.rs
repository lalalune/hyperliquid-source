//! RE-008 #3926. Compile-only users of the listener's certificate types.
use messages::{Address, Header, L1Map, Parent, Qc, Signature, Tc, TimeoutSignature};
use std::{collections::BTreeMap, hint::black_box, ptr::drop_in_place};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const _: () = {
    assert!(size_of::<(Address, Signature)>() == 96);
    assert!(size_of::<(Address, TimeoutSignature)>() == 104);
    assert!(size_of::<Qc>() == 104);
    assert!(size_of::<Option<Qc>>() == 104);
    assert!(size_of::<Tc>() == 144);
    assert!(size_of::<Parent>() == 248);
    assert!(size_of::<Header>() == 376);
    assert!(std::mem::offset_of!(Header, parent) == 24);
    assert!(std::mem::offset_of!(Tc, signatures) == 104);
};

#[inline(never)]
fn clear<T>(first: T, second: T, slot: &mut Option<T>) {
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
    black_box(drop_in_place::<Header> as *const ());
    black_box(clear::<Tc> as fn(_, _, _));
    black_box(foreach::<Address, Signature> as fn(_, _));
    #[cfg(tree)]
    black_box(drop_in_place::<BTreeMap<Address, TimeoutSignature>> as *const ());
}
