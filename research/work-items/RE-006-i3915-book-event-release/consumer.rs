//! MIT. Adapted from RE-010-i3919-exchange-flush-records for #115.
//! All padding is opaque. This probe never constructs a live record.
extern crate base;
// The second shape moves both halves earlier and shrinks each by one word.
// The remaining bytes in each envelope are opaque.
const DELTA: usize = 8;
use std::mem::ManuallyDrop;
type Row = [u64; 4];
type Rows = Vec<Row>;
#[repr(u64)]
pub enum Kind {
    A,
    B,
}
#[repr(C)]
struct Slot(Kind, [u8; 32], Option<Rows>);
#[repr(C)]
pub struct Half(
    ManuallyDrop<Option<Slot>>,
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
pub struct Payload(Node, Tail);
#[repr(C)]
pub struct Shifted(Node, Tail);
#[repr(transparent)]
struct Tail(ManuallyDrop<Option<Rows>>);
impl Drop for Tail {
    // The initialized field is released exactly once on either exit.
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}
pub enum Data {
    Shift(u64, Shifted),
    Plain(Payload, [u64; 2]),
    None,
}
#[repr(C)]
pub struct Names([u64; 2], String, [u64; 10], Label);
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
    Whole(Owned<Entry>, [u64; 8]),
    Store(Store),
}

#[unsafe(no_mangle)]
pub fn consume(_owner: *mut (), _record: Record) {}

#[repr(transparent)]
pub struct Owned<T>(ManuallyDrop<T>);
impl<T> Drop for Owned<T> {
    #[inline(never)]
    fn drop(&mut self) {
        // The single inner value is initialized and dropped only here.
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}
#[unsafe(no_mangle)]
pub fn optional() -> unsafe fn(*mut Option<Rows>) {
    std::ptr::drop_in_place::<Option<Rows>>
}

#[unsafe(no_mangle)]
pub fn data() -> unsafe fn(*mut Data) {
    std::ptr::drop_in_place::<Data>
}
#[unsafe(no_mangle)]
pub fn node() -> unsafe fn(*mut Node) {
    std::ptr::drop_in_place::<Node>
}

pub enum Label {
    Text(String),
    Other,
    None,
}

const _: () = {
    assert!(size_of::<Record>() == 712 - 2 * DELTA);
    assert!(size_of::<Item>() == 48);
    assert!(size_of::<Node>() == 168);
    assert!(size_of::<Event>() == 152);
    assert!(std::mem::offset_of!(Entry, 2) == 56 - DELTA);
};

#[repr(C)]
pub struct Part(
    [u64; 7 - DELTA / 8],
    ManuallyDrop<Option<Slot>>,
    [u8; 72],
    ManuallyDrop<Option<Rows>>,
    [u8; 80],
);
// Only the two initialized fields need cleanup. Release each once,
// outer first. The allocator cannot unwind.
impl Drop for Part {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            ManuallyDrop::drop(&mut self.3);
            ManuallyDrop::drop(&mut self.1)
        }
    }
}
#[unsafe(no_mangle)]
pub fn parts() -> unsafe fn(*mut [Part]) {
    std::ptr::drop_in_place::<[Part]>
}

const _: () = {
    assert!(size_of::<Part>() == 296 - DELTA);
    assert!(std::mem::offset_of!(Part, 1) == 56 - DELTA);
    assert!(std::mem::offset_of!(Part, 3) == 192 - DELTA);
};
