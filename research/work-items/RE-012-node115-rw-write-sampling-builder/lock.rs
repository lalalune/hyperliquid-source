//! The 0xb28-byte lock of RE-012-i3911-lock-drop with its write profile converted in place (0x567bb70).
use std::{
    hint::black_box,
    mem::{offset_of, size_of},
    ptr::drop_in_place,
};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Opaque destructors stand in for unmodeled state and observer helpers.
// Keep each call unwindable without specifying its behavior.
pub struct State([u64; 0x480 / 8]);
pub struct Observer([u64; 0x2a8 / 8 - 1], bool);
impl Drop for State {
    #[inline(never)]
    fn drop(&mut self) {
        black_box((|_: &mut State| {}) as fn(&mut State))(self)
    }
}
impl Drop for Observer {
    #[inline(never)]
    fn drop(&mut self) {
        black_box((|_: &mut Observer| {}) as fn(&mut Observer))(self)
    }
}
#[repr(C)]
struct Header {
    words: [u64; 2],
    name: String,
}
pub struct Lock {
    state: State,
    header: Header,
    guard: boundary::Guard,
    // +0x158 is the write profile (RE-012-i3911-b-write-sampling), +0x400 the read profile.
    write: boundary::Profile,
    read: boundary::Profile,
    tracking: Option<model::Tracking>,
}
impl Lock {
    pub fn with_tracking(mut self) -> Self {
        self.tracking = Some(model::Tracking::new(&self.header.name));
        self
    }
    // ProfiledRwLock::without_write_sampling with Profiles::without_write_sampling inlined.
    pub fn without_write_sampling(mut self) -> Self {
        self.write = self.write.without_sampling();
        self
    }
}
fn main() {
    black_box(Lock::without_write_sampling as fn(Lock) -> Lock);
    black_box(Lock::with_tracking as fn(Lock) -> Lock);
    black_box(drop_in_place::<Lock> as *const ());
    black_box(drop_in_place::<Option<model::Tracking>> as *const ());
    black_box(drop_in_place::<boundary::Liner> as *const ());
}

const _: () = {
    assert!(size_of::<Lock>() == 0xb28);
    assert!(offset_of!(Lock, header) + offset_of!(Header, name) == 0x10);
    assert!(offset_of!(Lock, tracking) == 0x28);
    assert!(offset_of!(Lock, guard) == 0x130);
    assert!(offset_of!(Lock, write) == 0x158);
    assert!(offset_of!(Lock, read) == 0x400);
    assert!(offset_of!(Lock, state) == 0x6a8);
};
