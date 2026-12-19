#[repr(C)]
pub struct Event(pub [u64; 21]);
impl Drop for Event {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(self);
    }
}
#[repr(u64)]
pub enum Record {
    Huge([u64; 88]) = 0,
    Event(Event) = 7,
}
#[no_mangle]
pub fn first(v: &mut Vec<Record>, s: std::array::IntoIter<Event, 1>) {
    append(v, s.map(Record::Event));
}
#[inline(never)]
fn append<I: Iterator<Item = Record>>(v: &mut Vec<Record>, iter: I) {
    v.extend(iter)
}
