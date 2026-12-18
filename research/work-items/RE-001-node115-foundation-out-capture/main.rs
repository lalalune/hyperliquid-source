use std::{
    collections::BTreeSet, hint::black_box, mem::ManuallyDrop as M, ptr::drop_in_place, sync::Arc,
};
type Key = [u8; 20];
type Tree = BTreeSet<Key>;
use node115_base::daily_liner::DailyLiner;
use shared::*;
pub struct Pair(pub Arc<A>, pub Arc<B>);
pub struct Four(pub Pair, pub Arc<C>, pub Arc<D>);
pub struct Three(
    pub Arc<Tree>,
    pub Arc<Vec<DailyLiner>>,
    pub Arc<Vec<DailyLiner>>,
);
#[repr(C)]
pub struct Count(pub Out, pub Arc<u64>);
#[repr(transparent)]
pub struct Buffer(pub [u8; 32]);
impl Drop for Buffer {
    #[inline]
    fn drop(&mut self) {
        unsafe { std::ptr::write_volatile(&mut self.0, [0; 32]) };
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        self.0 = const {
            let mut x = [0; 32];
            x[0] = 1;
            x
        };
    }
}
#[repr(C)]
pub struct Capture {
    pair: M<Pair>,
    tree: M<Tree>,
    four: M<Four>,
    padding: [u64; 3],
    tx: M<Count>,
    pad: [u64; 3],
    three: M<Three>,
    name: M<Arc<Name>>,
    log: M<Arc<D>>,
    subs: M<Arc<Subs>>,
    hash: M<Arc<Hash>>,
    routes: M<Arc<C>>,
    buf: M<Buffer>,
}
// Keep one guard per disjoint field. Each guard runs once on either normal
// return or unwind, while the original Capture is still exclusively borrowed.
// ManuallyDrop prevents a second release by the outer drop glue.
macro_rules! guard {
    ($name:ident, $capture:expr, $field:ident) => {
        let $name = {
            struct Guard(*mut Capture);
            impl Drop for Guard {
                #[inline(always)]
                fn drop(&mut self) {
                    unsafe { M::drop(&mut (*self.0).$field) }
                }
            }
            Guard($capture)
        };
    };
}
impl Drop for Capture {
    #[inline]
    fn drop(&mut self) {
        let ptr = self as *mut Self;
        guard!(_hash, ptr, hash);
        guard!(_three, ptr, three);
        guard!(_tree, ptr, tree);
        guard!(_four, ptr, four);
        guard!(_pair, ptr, pair);
        guard!(_subs, ptr, subs);
        guard!(_tx, ptr, tx);
        guard!(_log, ptr, log);
        guard!(_name, ptr, name);
        guard!(_routes, ptr, routes);
        guard!(_buf, ptr, buf);
    }
}
#[inline(never)]
fn walk(t: Tree, f: fn(Key)) {
    for k in t {
        f(k)
    }
}
fn main() {
    black_box(shared::release as *const ());
    black_box(walk as *const ());
    black_box(drop_in_place::<Capture> as *const ());
    black_box(drop_in_place::<Pair> as *const ());
    black_box(drop_in_place::<Three> as *const ());
    black_box(drop_in_place::<Four> as *const ());
    black_box(drop_in_place::<Count> as *const ());
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Capture>() == 0xe8);
    assert!(offset_of!(Capture, tree) == 0x10 && offset_of!(Capture, four) == 0x28);
    assert!(offset_of!(Capture, tx) == 0x60 && offset_of!(Capture, three) == 0x88);
    assert!(offset_of!(Capture, name) == 0xa0 && offset_of!(Capture, log) == 0xa8);
    assert!(offset_of!(Capture, subs) == 0xb0 && offset_of!(Capture, hash) == 0xb8);
    assert!(offset_of!(Capture, routes) == 0xc0 && offset_of!(Capture, buf) == 0xc8);
    assert!(size_of::<A>() == 0x328 && size_of::<B>() == 0x328);
    assert!(size_of::<C>() == 0x720 && size_of::<Subs>() == 0x6f0);
    assert!(size_of::<D>() == 0xb8 && size_of::<Name>() == 40);
};
