#![forbid(unsafe_code)]
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Branch {
    pub first: Vec<u8>,
    pub second: Vec<u8>,
    pub nested: Vec<Branch>,
    pub last: Vec<u8>,
    pub opaque: [u64; 9],
}

pub struct Entry {
    pub chunks: Option<Vec<[u8; 32]>>,
    pub branch: Branch,
    pub opaque: [u64; 13],
}

pub enum Pending {
    Data(Vec<Entry>),
    Empty,
    Closed,
}

fn main() {
    black_box(std::ptr::drop_in_place::<Pending> as unsafe fn(*mut Pending));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout_matches_recursive_and_pending_drops() {
        assert_eq!(size_of::<Branch>(), 168);
        assert_eq!(offset_of!(Branch, nested), 48);
        assert_eq!(offset_of!(Branch, last), 72);
        assert_eq!(size_of::<Entry>(), 296);
        assert_eq!(offset_of!(Entry, branch), 0);
        assert_eq!(offset_of!(Entry, chunks), 168);
        assert_eq!(size_of::<Pending>(), 24);
    }
}
