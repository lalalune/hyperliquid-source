//! MIT, node #115. Adapted from RE-010-i3919-exchange-flush-records
//! (entry, tree and event models) and RE-010-i3919-exchange-record-clear.
//! This models release only. Names do not assert nominal types.
//! All padding is opaque. This probe never constructs a live record.

#[cfg(not(test))]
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
pub struct Payload(Node, Storage<Row>);
#[repr(C)]
pub struct Shifted(Node, Storage<Row>);
pub enum Data {
    Shift(u64, Shifted),
    Plain(Payload, [u64; 2]),
    None,
}
#[repr(C)]
pub struct Names([u64; 2], String, [u64; 10], Storage<u8>);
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
use std::mem::MaybeUninit;
#[repr(C)]
// Valid only for trivially droppable rows. A positive signed capacity
// implies a live, uniquely owned allocation for that many T. Zero and
// negative capacities supply no storage and do not require a pointer.
struct Storage<T>(isize, MaybeUninit<*mut T>, MaybeUninit<usize>);
impl<T> Drop for Storage<T> {
    #[inline(always)]
    fn drop(&mut self) {
        if self.0 > 0 {
            // No live element needs drop. Only release the storage.
            unsafe {
                drop(Vec::from_raw_parts(
                    self.1.assume_init(),
                    0,
                    self.0 as usize,
                ))
            }
        }
    }
}
#[repr(C)]
struct Side(
    u32,
    [u8; 36],
    MaybeUninit<Storage<Row>>,
    [u8; 72],
    ManuallyDrop<Storage<Row>>,
    [u8; 136 - DELTA],
);
impl Drop for Side {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            // The outer field is live. Only an active tag initializes
            // the inner storage. Both drops are non-unwinding.
            ManuallyDrop::drop(&mut self.4);
            if self.0 != 2 {
                self.2.assume_init_drop()
            }
        }
    }
}
#[repr(C)]
pub struct Inline(Flag, [u64; 6 - DELTA / 8], Side, Side, [u64; DELTA / 8]);

pub enum Record {
    Empty,

    Nested(Data),
    Text(Names),
    Many(Vec<Entry>),
    One(Inline),
    Event(Event),
    Another(Inline),
    // Codegen control. Remove the Unpin assumption on Record to
    // keep the backing pointer reload across element destruction.
    Whole(std::marker::PhantomPinned, Inline, [u64; 8]),
    Store(Store),
}
#[unsafe(no_mangle)]
pub fn record() -> unsafe fn(*mut Record) {
    std::ptr::drop_in_place::<Record>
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
pub fn event() -> unsafe fn(*mut Event) {
    std::ptr::drop_in_place::<Event>
}
#[unsafe(no_mangle)]
pub fn node() -> unsafe fn(*mut Node) {
    std::ptr::drop_in_place::<Node>
}

const _: () = {
    assert!(size_of::<Record>() == 712 - 2 * DELTA);
    assert!(size_of::<Inline>() == size_of::<Entry>());
    assert!(size_of::<Side>() == size_of::<Half>());
    assert!(std::mem::offset_of!(Inline, 2) == 56 - DELTA);
    assert!(std::mem::offset_of!(Side, 2) == 40);
    assert!(std::mem::offset_of!(Side, 4) == 136);
    assert!(std::mem::offset_of!(Names, 3) == 120);
    assert!(size_of::<Item>() == 48);
    assert!(size_of::<Node>() == 168);
    assert!(size_of::<Event>() == 152);
    assert!(std::mem::offset_of!(Entry, 2) == 56 - DELTA);
};

// MIT. Compile with the eight-slot record from the flush-records probe.
#[unsafe(no_mangle)]
pub fn clear(records: &mut Vec<Record>) {
    records.clear()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The dispatcher reads the initialized first word of these variants.
    fn word(record: &Record) -> u64 {
        unsafe { std::ptr::from_ref(record).cast::<u64>().read() }
    }

    fn absent(capacity: isize) -> Storage<Row> {
        assert!(capacity <= 0);
        Storage(capacity, MaybeUninit::uninit(), MaybeUninit::uninit())
    }

    fn rows() -> Storage<Row> {
        let mut v = ManuallyDrop::new(Vec::<Row>::with_capacity(1));
        Storage(
            v.capacity() as isize,
            MaybeUninit::new(v.as_mut_ptr()),
            MaybeUninit::new(0),
        )
    }

    fn entry(flag: Flag) -> Inline {
        let inactive = Side(
            2,
            [0; 36],
            MaybeUninit::uninit(),
            [0; 72],
            ManuallyDrop::new(absent(isize::MIN)),
            [0; 136 - DELTA],
        );
        let active = Side(
            0,
            [0; 36],
            MaybeUninit::new(rows()),
            [0; 72],
            ManuallyDrop::new(rows()),
            [0; 136 - DELTA],
        );
        Inline(flag, [0; 6 - DELTA / 8], inactive, active, [0; DELTA / 8])
    }

    #[test]
    fn dispatch_words() {
        assert_eq!(word(&Record::Empty), 2);
        assert_eq!(word(&Record::Nested(Data::None)), 3);
        assert_eq!(word(&Record::Many(Vec::new())), 5);
        assert_eq!(word(&Record::One(entry(Flag::A))), 6);
        assert_eq!(word(&Record::Event(Event::Last(0))), 7);
        assert_eq!(word(&Record::Another(entry(Flag::B))), 8);
        for (flag, value) in [(Flag::A, 0), (Flag::B, 1)] {
            assert_eq!(
                word(&Record::Whole(
                    std::marker::PhantomPinned,
                    entry(flag),
                    [0; 8]
                )),
                value
            );
        }
        assert!(word(&Record::Store(Store::Queue(VecDeque::new()))) > 9);
    }

    #[test]
    fn zero_negative_and_positive_storage() {
        for cap in [isize::MIN, -1, 0] {
            drop(absent(cap));
        }
        drop(rows());
        drop(entry(Flag::B));
    }

    #[test]
    fn clear_reuses_vector() {
        let mut events = Vec::with_capacity(3);
        let ptr = events.as_ptr();
        let cap = events.capacity();
        clear(&mut events);
        events.push(Record::One(entry(Flag::B)));
        events.push(Record::Many(Vec::new()));
        events.push(Record::Store(Store::Map(BTreeMap::new())));
        clear(&mut events);
        assert!(events.is_empty());
        assert_eq!((events.as_ptr(), events.capacity()), (ptr, cap));
    }
}
