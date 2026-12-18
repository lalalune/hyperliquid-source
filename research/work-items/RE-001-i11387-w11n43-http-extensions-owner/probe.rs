// SPDX-License-Identifier: MIT
// Independent driver; imported module retains its original MIT/Apache-2.0 terms.
#[path = "../RE-015-node115-info-api-identity-batch-10/harness/vendor/http-0.2.12/src/extensions.rs"]
#[cfg(any(public_candidate,test))]
mod public_http;
#[no_mangle]
#[inline(never)]
#[cfg(any(public_candidate,test))]
pub fn public_extend(a: &mut public_http::Extensions, b: public_http::Extensions) { a.extend(b) }
#[cfg(allocator_probe)]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    pub struct ProbeAllocator;
    extern "C" {
        fn malloc(size: usize) -> *mut u8;
        fn mallocx(size: usize, flags: i32) -> *mut u8;
        fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }
    }
    unsafe impl GlobalAlloc for ProbeAllocator {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            if flags(l) == 0 { malloc(l.size()) } else { mallocx(l.size(), flags(l)) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { sdallocx(p, l.size(), flags(l)) }
    }
    #[global_allocator]
    static ALLOCATOR: ProbeAllocator = ProbeAllocator;
}

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
#[derive(Default)]
pub struct Identity(u64);
impl Hasher for Identity {
    fn write(&mut self, _: &[u8]) { panic!("only TypeId keys are supported") }
    fn write_u64(&mut self, value: u64) { self.0 = value; }
    fn finish(&self) -> u64 { self.0 }
}
type Value = Box<dyn Any + Send + Sync>;
type Map = HashMap<TypeId, Value, BuildHasherDefault<Identity>>;
#[derive(Default)]
pub struct Recovered(Option<Box<Map>>);
#[no_mangle]
#[inline(never)]
#[cfg(any(recovered_candidate,test))]
pub fn recovered_extend(dst: &mut Recovered, src: Recovered) {
    if let Some(incoming) = src.0 {
        if let Some(existing) = dst.0.as_mut() {
            existing.extend(*incoming);
        } else {
            dst.0 = Some(incoming);
        }
    }
}
#[no_mangle]
#[inline(never)]
#[cfg(random_candidate)]
pub fn random_state_extend(dst: &mut Option<Box<HashMap<TypeId, Value>>>, src: Option<Box<HashMap<TypeId, Value>>>) {
    if let Some(incoming) = src {
        if let Some(existing) = dst { existing.extend(*incoming); }
        else { *dst = Some(incoming); }
    }
}
#[no_mangle]
#[inline(never)]
#[cfg(unboxed_candidate)]
pub fn unboxed_extend(dst: &mut Map, src: Map) { dst.extend(src); }
#[no_mangle]
#[inline(never)]
#[cfg(any(replacement_candidate,test))]
pub fn replace_map(dst: &mut Recovered, src: Recovered) { if src.0.is_some() { *dst = src; } }

#[cfg(test)]
mod tests {
    use super::*;
    fn model(mask: u8, base: u32, allocated_empty: bool) -> Recovered {
        let mut map = Map::default();
        if mask & 1 != 0 { map.insert(TypeId::of::<u8>(), Box::new(base as u8)); }
        if mask & 2 != 0 { map.insert(TypeId::of::<u16>(), Box::new(base as u16)); }
        if mask & 4 != 0 { map.insert(TypeId::of::<u32>(), Box::new(base)); }
        Recovered(if allocated_empty || mask != 0 { Some(Box::new(map)) } else { None })
    }
    fn public(mask: u8, base: u32, allocated_empty: bool) -> public_http::Extensions {
        let mut map = public_http::Extensions::new();
        if allocated_empty { map.insert(0u64); map.remove::<u64>(); }
        if mask & 1 != 0 { map.insert(base as u8); }
        if mask & 2 != 0 { map.insert(base as u16); }
        if mask & 4 != 0 { map.insert(base); }
        map
    }
    #[test]
    fn exhaustive_presence_and_empty_states() {
        let mut cases = 0;
        for a in 0..8 { for b in 0..8 { for ae in [false,true] { for be in [false,true] {
            let mut actual = model(a, 17, ae);
            let mut expected = public(a, 17, ae);
            recovered_extend(&mut actual, model(b, 29, be));
            public_extend(&mut expected, public(b, 29, be));
            macro_rules! check { ($t:ty) => {
                assert_eq!(actual.0.as_ref().and_then(|m|m.get(&TypeId::of::<$t>())).and_then(|v|v.downcast_ref::<$t>()), expected.get::<$t>());
            }; }
            check!(u8); check!(u16); check!(u32);
            assert_eq!(actual.0.as_ref().map_or(0,|m|m.len()), expected.len());
            cases += 1;
        }}}}
        assert_eq!(cases, 256);
    }
    #[test]
    fn ownership_transfer_and_empty_source() {
        let incoming = model(7, 29, false);
        let ptr = incoming.0.as_ref().unwrap().as_ref() as *const Map;
        let mut dst = Recovered::default();
        recovered_extend(&mut dst, incoming);
        assert_eq!(ptr, dst.0.as_ref().unwrap().as_ref() as *const Map);
        recovered_extend(&mut dst, Recovered::default());
        assert_eq!(ptr, dst.0.as_ref().unwrap().as_ref() as *const Map);
    }
    #[test]
    fn replacing_one_type_drops_old_value_once() {
        use std::sync::{Arc, atomic::{AtomicUsize,Ordering}};
        struct Count(Arc<AtomicUsize>);
        impl Drop for Count { fn drop(&mut self) { self.0.fetch_add(1,Ordering::SeqCst); } }
        let count = Arc::new(AtomicUsize::new(0));
        let mut dst = model(1, 17, false);
        let mut src = model(2, 29, false);
        dst.0.as_mut().unwrap().insert(TypeId::of::<Count>(), Box::new(Count(count.clone())));
        src.0.as_mut().unwrap().insert(TypeId::of::<Count>(), Box::new(Count(count.clone())));
        recovered_extend(&mut dst, src);
        assert_eq!(count.load(Ordering::SeqCst), 1);
        drop(dst);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }
    #[test]
    fn replacement_alternative_loses_disjoint_key() {
        let mut dst = model(1, 17, false);
        replace_map(&mut dst, model(2, 29, false));
        assert!(!dst.0.as_ref().unwrap().contains_key(&TypeId::of::<u8>()));
    }
}
