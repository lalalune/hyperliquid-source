//! RE-001 #3906. Compile-only model of node_ip_updater cancellation.
//! Adapted from RE-001-node115-foundation-launch-drops (MIT). Opaque Rust
//! calls describe external contracts only. No polling implementation is claimed.
#![allow(dead_code)]
use std::future::Future;

struct Entry([u64; 12]);
unsafe extern "Rust" {
    fn release_entry(t: &mut Entry);

    fn wait() -> Timer;
}
impl Drop for Entry {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_entry(self) }
    }
}
// Both handle variants have the same counter layout but distinct finalizers.
enum Handle {
    A(Shared<u32>),
    B(Shared<u16>),
}
#[repr(C)]
struct Timer([u64; 3], Handle, Entry);
impl Future for Timer {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        std::hint::black_box(self);
        std::task::Poll::Pending
    }
}
// Model the visible fast path only. Finalization belongs to the external helper.
use std::sync::atomic::{AtomicUsize, Ordering, fence};
#[repr(transparent)]
struct Shared<T>(&'static AtomicUsize, std::marker::PhantomData<T>)
where
    T: Finalize;
trait Finalize: Sized {
    fn last(s: &mut Shared<Self>);
}
unsafe extern "Rust" {
    fn slow_a(s: &mut Shared<u32>);
    fn slow_b(s: &mut Shared<u16>);
    fn slow_capture(s: &mut Shared<u64>);
}
impl Finalize for u32 {
    fn last(s: &mut Shared<Self>) {
        unsafe { slow_a(s) }
    }
}
impl Finalize for u16 {
    fn last(s: &mut Shared<Self>) {
        unsafe { slow_b(s) }
    }
}
impl Finalize for u64 {
    fn last(s: &mut Shared<Self>) {
        unsafe { slow_capture(s) }
    }
}
impl<T: Finalize> Drop for Shared<T> {
    #[inline]
    fn drop(&mut self) {
        if self.0.fetch_sub(1, Ordering::Release) == 1 {
            fence(Ordering::Acquire);
            T::last(self);
        }
    }
}
fn glue<T>(_: &T) -> *const () {
    std::ptr::drop_in_place::<T> as *const ()
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::BTreeMap;
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
type Map = BTreeMap<[u8; 20], ()>;
type Wide = L1Map<[u8; 20], [u32; 3]>;
type Narrow = L1Map<[u8; 20], u32>;
unsafe extern "Rust" {
    fn slow_second(s: &mut Shared<u8>);
    fn wide() -> Wide;
    fn narrow() -> Narrow;
    fn consume_now() -> bool;
    fn use_maps(a: &Wide, b: Narrow, c: &Map);
}
impl Finalize for u8 {
    fn last(s: &mut Shared<Self>) {
        unsafe { slow_second(s) }
    }
}
#[unsafe(no_mangle)]
fn ip(
    first: Shared<u64>,
    second: Shared<u8>,
    map: Map,
    address: [u8; 20],
    saved: [u8; 12],
) -> *const () {
    let job = std::mem::ManuallyDrop::new(async move {
        std::hint::black_box((&first, &second, &map, &address));
        // The wider map survives across iterations. The narrower one may be moved before suspension.
        let a = unsafe { wide() };
        loop {
            let b = unsafe { narrow() };
            let c = map.clone();
            if unsafe { consume_now() } {
                unsafe { use_maps(&a, b, &c) }
            }
            async { async { unsafe { wait() }.await }.await }.await;
            std::hint::black_box(saved);
        }
    });
    glue(&*job)
}
#[unsafe(no_mangle)]
// Keep both traversal directions and each concrete map drop available to rustc.
pub fn next_iter() {
    use std::collections::btree_map::IntoIter;
    use std::hint::black_box;
    macro_rules! anchors {
        ($t:ty) => {{
            black_box(<IntoIter<[u8; 20], $t> as Iterator>::next as *const ());
            black_box(<IntoIter<[u8; 20], $t> as DoubleEndedIterator>::next_back as *const ());
            black_box(std::ptr::drop_in_place::<BTreeMap<[u8; 20], $t>> as *const ());
        }};
    }
    anchors!(u32);
    anchors!([u32; 3]);
    anchors!(());
}
