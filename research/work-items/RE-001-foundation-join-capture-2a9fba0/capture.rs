use std::sync::Arc;
#[repr(u64)]
enum Decision {
    Yes,
    No,
}
#[repr(C)]
struct Header(Decision, [u64; 5]);
#[repr(C)]
struct Shared(Arc<Config>, Mode);
#[repr(u64)]
enum Mode {
    A,
    B,
    C,
}

#[repr(C)]
struct Front(std::mem::ManuallyDrop<Vec<u8>>, [u64; 73]);
impl Drop for Front {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { sink(1, self as *mut _ as P) }
    }
}
#[repr(u8)]
enum Flag {
    A,
    B,
    C,
}
#[repr(C)]
struct Back(Flag, [u64; 4]);
impl Drop for Back {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { sink(3, self as *mut _ as P) }
    }
}
#[repr(u8)]
enum Pair {
    Present([u64; 5], Arc<Left>, Arc<Right>),
    Absent,
}
struct Block {
    back: Back,
    front: Front,
    context: Arc<Context>,
    pair: Pair,
    extra: [u64; 2],
}
#[used]
static KEEP_PAIR: unsafe fn(*mut Pair) = std::ptr::drop_in_place::<Pair>;
#[repr(C)]
struct Owners(Receiver, Arc<Count>, [u64; 3]);
struct Receiver(Arc<Queue>);
impl Drop for Receiver {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { sink(2, self as *mut _ as P) }
    }
}
struct Capture {
    state: Box<Outer<F13>>,
    owners: Owners,
    shared: Shared,
    header: Header,
    block: Block,
}
const _: () = {
    assert!(std::mem::size_of::<Capture>() == 848);
    assert!(std::mem::align_of::<Capture>() == 8);
    assert!(std::mem::size_of::<Option<Capture>>() == 848);
    assert!(std::mem::offset_of!(Block, pair) == 608);
    assert!(std::mem::offset_of!(Block, back) == 672);
    assert!(std::mem::offset_of!(Block, context) == 712);
    assert!(std::mem::offset_of!(Capture, state) == 800);
    assert!(std::mem::offset_of!(Capture, owners) == 808);
    assert!(std::mem::offset_of!(Capture, shared) == 48);
    assert!(std::mem::offset_of!(Capture, block) == 64);
};
#[no_mangle]
#[used]
static CAPTURE_DROP: unsafe fn(*mut Capture) = std::ptr::drop_in_place::<Capture>;
