#![forbid(unsafe_code)]
#[path = "../../../src/node115-db/src/snapshot.rs"]
pub mod snapshot;
use snapshot::Record;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Default)]
pub struct Entry {
    pub extra: Option<Vec<[u8; 32]>>,
    pub record: Record,
    pub opaque: [u64; 13],
}

// Two non-owning variants model the outer sign check. The original
// discriminant names and the contents of the opaque words are unknown.
pub enum Batch {
    EmptyA,
    Entries(Vec<Entry>),
    EmptyB,
}

fn main() {
    black_box(std::ptr::drop_in_place::<Batch> as unsafe fn(*mut Batch));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn native_stride_and_owned_fields() {
        assert_eq!(size_of::<Batch>(), 24);
        assert_eq!(size_of::<Entry>(), 296);
        assert_eq!(offset_of!(Entry, record), 0);
        assert_eq!(offset_of!(Entry, extra), 168);
        assert_eq!(size_of::<Record>(), 168);
    }

    #[test]
    fn empty_variants_and_nested_allocations() {
        drop(Batch::EmptyA);
        drop(Batch::EmptyB);
        drop(Batch::Entries(Vec::new()));
        let mut entries = Vec::with_capacity(5);
        for extra in [None, Some(Vec::new()), Some(vec![[1; 32]; 3])] {
            let mut item = Entry {
                extra,
                ..Entry::default()
            };
            item.record.children.push(Record::default());
            entries.push(item);
        }
        drop(Batch::Entries(entries));
    }
}
