use std::{hint::black_box, sync::Arc};
use up::Handle;
#[repr(u8)]
pub enum Kind {
    One,
    Two,
}
pub struct Table(Vec<u8>, Arc<Handle<2>>, Kind);
pub struct Tables(Table, Table, Table);
pub struct Callback(&'static fn(&Callback));
pub struct Subscription(Option<&'static Callback>);
impl Drop for Subscription {
    fn drop(&mut self) {
        if let Some(cb) = self.0 {
            (cb.0)(cb)
        }
    }
}
use std::{
    cell::UnsafeCell, collections::hash_map::DefaultHasher, collections::HashMap,
    hash::BuildHasherDefault,
};
type Observer = Handle<76>;
type Observers = HashMap<[u8; 20], Observer, BuildHasherDefault<DefaultHasher>>;
// Layout adapted from RE-001-node115-foundation-lock-observers (MIT).
// The observer and its map only supply a drop boundary in this probe.
pub struct Tail {
    pad: u64,
    local: UnsafeCell<Observer>,
    more: u64,
    table: UnsafeCell<Observers>,
    other: u64,
    callback: Box<dyn Send>,
}

#[repr(C)]
pub struct Prefix(
    Vec<u8>,
    [u64; 7],
    Subscription,
    [u64; 2],
    Arc<Handle<4>>,
    u64,
    Arc<Handle<4>>,
    u64,
);
#[repr(C)]
pub struct Client(Kind, Prefix, Handle<5>, Tail);
pub struct Server(Arc<Handle<1>>, Tables, Arc<Handle<3>>, Client, u8);
#[repr(C)]
pub struct Inner([std::sync::atomic::AtomicUsize; 2], Server);
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Inner>() == 1024 && offset_of!(Inner, 1) == 16);
    assert!(offset_of!(Server, 1) == 0 && offset_of!(Server, 2) == 0x3e0);
    assert!(size_of::<Table>() == 40 && offset_of!(Table, 1) == 24);
    assert!(size_of::<Client>() == 864 && offset_of!(Client, 1) == 8);
    assert!(offset_of!(Client, 2) == 144 && offset_of!(Client, 3) == 184);
    assert!(
        offset_of!(Prefix, 2) == 80 && offset_of!(Prefix, 4) == 104 && offset_of!(Prefix, 6) == 120
    );
    assert!(std::mem::size_of::<Server>() == 0x3f0);
    assert!(std::mem::offset_of!(Server, 0) == 0x3d8);
    assert!(std::mem::offset_of!(Server, 3) == 0x78);
};
#[inline(never)]
pub fn entry() {
    black_box(std::ptr::drop_in_place::<Inner> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Arc<Server>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Tables> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Tail> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Client> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Table> as unsafe fn(_));
}
