//! Array extension and partial element drop. Build for inspection only.
//! Event layout adapted from RE-006-i3915-book-event-release/record.rs (MIT).
use std::collections::BTreeSet;

#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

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
pub enum Record {
    Other([u64; 88]) = 0,
    Nested(Event) = 7,
}

const _: () = {
    assert!(size_of::<Event>() == 152);
    assert!(size_of::<Record>() == 712);
};

#[no_mangle]
pub fn extend(v: &mut Vec<Record>, i: std::array::IntoIter<Event, 1>) {
    v.extend(i.map(Record::Nested))
}

#[no_mangle]
pub fn hold() -> unsafe fn(*mut [Event]) {
    std::ptr::drop_in_place::<[Event]>
}
