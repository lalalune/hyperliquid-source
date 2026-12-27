//! Drop of one record of a perpetual book's event list (#115 0x5a3e1d0). Adapted from the MIT probe of
//! RE-010-i3919-exchange-flush-records, whose records have the same variants but a vector element of another drop.
//! Fields that the drop does not touch are opaque.
#![allow(dead_code)]
#[cfg(not(test))]
mod jem;
// The spot form of the record has 16 bytes more (DELTA = 0).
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
pub struct Payload(Node, Option<Rows>);
#[repr(C)]
pub struct Shifted(Node, Option<Rows>);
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
    Many(Vec<element::Element>),
    One(Entry),
    Event(Event),
    Another(Entry),
    Whole(Entry, [u64; 8], std::marker::PhantomPinned),
    Store(Store),
}
#[unsafe(no_mangle)]
pub fn record() -> unsafe fn(*mut Record) {
    std::ptr::drop_in_place::<Record>
}
/// The vector element. Its drop stays a call that may unwind, because it is compiled in another codegen unit.
pub mod element {
    use super::*;
    #[repr(transparent)]
    pub struct Element(ManuallyDrop<Entry>);
    #[cfg(test)]
    impl Element {
        pub fn new(e: Entry) -> Self {
            Self(ManuallyDrop::new(e))
        }
    }
    impl Drop for Element {
        #[inline(never)]
        fn drop(&mut self) {
            // SAFETY: the value is initialized and dropped only here.
            unsafe { ManuallyDrop::drop(&mut self.0) }
        }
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
pub fn event() -> unsafe fn(*mut Event) {
    std::ptr::drop_in_place::<Event>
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

#[cfg(test)]
mod tests {
    use super::*;
    fn tag(r: &Record) -> u64 {
        // SAFETY: every variant writes the first word, and the record is alive.
        unsafe { *(r as *const Record as *const u64) }
    }
    fn half(rows: usize) -> Half {
        Half(
            ManuallyDrop::new(Some(Slot(Kind::B, [0; 32], Some(Vec::with_capacity(rows))))),
            [0; 72],
            ManuallyDrop::new(Some(Vec::with_capacity(rows))),
            [0; 136 - DELTA],
        )
    }
    fn entry(rows: usize) -> Entry {
        Entry(Flag::A, [0; 6 - DELTA / 8], half(rows), half(rows + 1), [0; DELTA / 8])
    }
    fn tree(depth: usize) -> Node {
        let children = (0..depth).map(|_| tree(depth - 1)).collect();
        Node("coin".to_owned(), String::new(), children, "kind".to_owned(), [0; 9])
    }
    #[test]
    fn first_words_select_the_arms() {
        assert_eq!(tag(&Record::Empty), 2);
        assert_eq!(tag(&Record::Nested(Data::None)), 3);
        assert_eq!(tag(&Record::Many(Vec::new())), 5);
        assert_eq!(tag(&Record::One(entry(1))), 6);
        assert_eq!(tag(&Record::Event(Event::Other(1))), 7);
        assert_eq!(tag(&Record::Another(entry(1))), 8);
        assert!(tag(&Record::Whole(entry(1), [0; 8], std::marker::PhantomPinned)) < 2);
        assert_eq!(tag(&Record::Store(Store::Queue(VecDeque::new()))), 10);
    }
    #[test]
    fn owned_parts_are_released() {
        for n in 0..3 {
            drop(Record::Whole(entry(n), [0; 8], std::marker::PhantomPinned));
            drop(Record::Another(entry(n)));
            drop(Record::Many((0..n).map(|i| element::Element::new(entry(i))).collect()));
            drop(Record::Nested(Data::Plain(Payload(tree(n), Some(Vec::with_capacity(n))), [0; 2])));
            drop(Record::Nested(Data::Shift(1, Shifted(tree(n), None))));
            drop(Record::Store(Store::Map((0..n as u8).map(|i| ([i; 20], vec![1; n])).collect())));
            drop(Record::Store(Store::Queue((0..n as u8).map(|i| Item([i; 20], vec![1; n])).collect())));
            drop(Record::Text(Names([0; 2], "a".repeat(n), [0; 10], Label::Text("b".repeat(n)))));
        }
    }
}
