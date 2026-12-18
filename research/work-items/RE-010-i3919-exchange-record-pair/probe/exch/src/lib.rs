//! MIT. Static record destructor model for #115.
//! All padding is opaque. This probe never constructs a live record.
extern crate base;
// The second shape moves both halves earlier and shrinks each by one word.
// The remaining bytes in each envelope are opaque.
const DELTA: usize = 0;
use std::mem::{ManuallyDrop, MaybeUninit};
type Row = [u64; 4];
type Rows = Vec<Row>;
#[repr(u32)]
pub enum Kind {
    A,
    B,
    Empty,
}
#[repr(C)]
struct Slot(Kind, [u8; 36], MaybeUninit<Buffer>);
#[repr(C)]
struct Buffer {
    capacity: isize,
    ptr: *mut Row,
    len: usize,
}
impl Drop for Slot {
    #[inline(always)]
    fn drop(&mut self) {
        if !matches!(self.0, Kind::Empty) {
            // Invariant of this model: either active kind initializes Buffer.
            // Positive capacity denotes sole ownership of an allocation of that
            // many Rows from the global allocator. Rows have no drop glue.
            let b = unsafe { self.2.assume_init_ref() };
            if b.capacity > 0 {
                unsafe { drop(Vec::from_raw_parts(b.ptr, 0, b.capacity as usize)) };
            }
        }
    }
}
#[repr(C)]
pub struct Half(
    ManuallyDrop<Slot>,
    [u8; 72],
    ManuallyDrop<Option<Rows>>,
    [u8; 136 - DELTA],
);
impl Drop for Half {
    #[inline(always)]
    // Both fields are initialized. Their payloads only deallocate,
    // so neither drop unwinds. ManuallyDrop suppresses field drop glue.
    fn drop(&mut self) {
        unsafe {
            ManuallyDrop::drop(&mut self.2);
            ManuallyDrop::drop(&mut self.0)
        }
    }
}
#[repr(C)]
pub struct Entry(Flag, [u64; 6 - DELTA / 8], Half, Half, [u64; DELTA / 8]);
const _: () = {
    assert!(size_of::<Entry>() == 648 - 2 * DELTA);
    assert!(size_of::<Half>() == 296 - DELTA);
    assert!(std::mem::offset_of!(Half, 2) == 136);
    assert!(std::mem::offset_of!(Slot, 2) == 40);
};
#[unsafe(no_mangle)]
pub fn expose() -> unsafe fn(*mut Entry) {
    std::ptr::drop_in_place::<Entry>
}
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[repr(C)]
pub struct Node(String, String, Vec<Node>, String, [u64; 9]);
#[repr(C)]
pub struct Payload(Node, Optional<Row>);
#[repr(C)]
pub struct Shifted(Node, Optional<Row>);
pub enum Data {
    Shift(u64, Shifted),
    Plain(Payload, [u64; 2]),
    None,
}
#[repr(C)]
pub struct Names([u64; 2], String, [u64; 10], Optional<u8>);
#[repr(C)]
pub struct Item([u8; 20], Vec<u64>);
pub enum Store {
    Map(BTreeMap<[u8; 20], Vec<u64>>),
    Queue(VecDeque<Item>),
}
#[repr(C)]
pub struct Row7(String, String, u64, BTreeSet<u64>, BTreeSet<u64>);
#[repr(C)]
pub struct Details(String, u64, String, u64, String, String, [u64; 5]);
pub enum Event {
    Created(Details),
    Other(u64),
    Question(Row7, u64),
    Last(u64),
}
#[repr(u64)]
pub enum Flag {
    A,
    B,
}
pub enum Record {
    Empty,
    Nested(Data),
    Text(Names),
    Many(Vec<Owned<Entry>>),
    One(Owned<Entry>),
    Event(Event),
    Another(Owned<Entry>),
    Whole(Owned<Entry>, [u64; 8]),
    Store(Store),
}
#[unsafe(no_mangle)]
pub fn record() -> unsafe fn(*mut Record) {
    std::ptr::drop_in_place::<Record>
}
#[repr(transparent)]
pub struct Owned<T>(ManuallyDrop<T>);
impl<T> Drop for Owned<T> {
    #[inline(never)]
    fn drop(&mut self) {
        // The single inner value is initialized and dropped only here.
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}
#[repr(C)]
pub struct Optional<T>(isize, *mut T, usize);
impl<T> Drop for Optional<T> {
    #[inline(always)]
    fn drop(&mut self) {
        if self.0 > 0 {
            // As in Slot, positive capacity means unique ownership.
            // Only trivially droppable u8 and Row are instantiated.
            unsafe { drop(Vec::from_raw_parts(self.1, 0, self.0 as usize)) }
        }
    }
}
#[unsafe(no_mangle)]
pub fn optional() -> unsafe fn(*mut Optional<Row>) {
    std::ptr::drop_in_place::<Optional<Row>>
}

#[unsafe(no_mangle)]
pub fn data() -> unsafe fn(*mut Data) {
    std::ptr::drop_in_place::<Data>
}
#[unsafe(no_mangle)]
pub fn event() -> unsafe fn(*mut Event) {
    std::ptr::drop_in_place::<Event>
}
#[unsafe(no_mangle)]
pub fn node() -> unsafe fn(*mut Node) {
    std::ptr::drop_in_place::<Node>
}

const _: () = {
    assert!(size_of::<Record>() == 712 - 2 * DELTA);
    assert!(size_of::<Item>() == 48);
    assert!(size_of::<Node>() == 168);
    assert!(size_of::<Event>() == 152);
    assert!(std::mem::offset_of!(Entry, 2) == 56 - DELTA);
};
