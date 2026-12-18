#![forbid(unsafe_code)]

#[derive(Debug, Eq, PartialEq)]
pub struct Entry(pub [u64; 5]);

impl Drop for Entry {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(self);
        if std::hint::black_box(false) {
            panic!("drop control");
        }
    }
}

#[inline(never)]
pub fn finish(iter: std::vec::IntoIter<Entry>) -> Vec<Entry> {
    iter.map(|entry| entry).collect()
}
