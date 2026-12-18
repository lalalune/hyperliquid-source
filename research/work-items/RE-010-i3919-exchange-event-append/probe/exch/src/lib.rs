//! MIT. Static #115 one-element registration event adapter.
extern crate base;
use std::collections::BTreeSet;
#[repr(C)]
pub struct Row(String, String, u64, BTreeSet<u64>, BTreeSet<u64>);
#[repr(C)]
pub struct Details(String, u64, String, u64, String, String, [u64; 5]);
pub enum Event {
    Created(ManuallyDrop<Details>),
    Other(u64),
    Question(ManuallyDrop<Row>, u64),
    Last(u64),
}
#[repr(u64)]
pub enum Record {
    Huge([u64; 88]) = 0,
    Event(Event) = 7,
}

const _: () = assert!(size_of::<Event>() == 152 && size_of::<Record>() == 712);
#[unsafe(no_mangle)]
pub fn enter(v: &mut Vec<Record>, s: std::array::IntoIter<Event, 1>) {
    append(v, s.map(Record::Event));
}
#[inline(never)]
fn append<I: Iterator<Item = Record>>(v: &mut Vec<Record>, iter: I) {
    v.extend(iter)
}
use std::mem::ManuallyDrop;
// SAFETY: The active payload is initialized. Only this destructor drops it,
// once, and ManuallyDrop prevents a second field drop on normal or panic exit.
impl Drop for Event {
    #[inline(always)]
    fn drop(&mut self) {
        match self {
            Self::Question(x, _) => unsafe { ManuallyDrop::drop(x) },
            Self::Created(x) => unsafe { ManuallyDrop::drop(x) },
            _ => {}
        }
    }
}
