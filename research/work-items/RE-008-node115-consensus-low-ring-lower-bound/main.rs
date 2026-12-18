//! Independently authored instantiation of the 96-byte ring lower-bound helper.
use std::collections::VecDeque;
#[repr(C)]
pub struct Row { pub key: u64, pub opaque: [u8;88] }
#[no_mangle]
#[inline(never)]
pub fn lower_bound(rows: &VecDeque<Row>, key: &u64)->usize { { let predicate = |r: &Row| r.key < *key; std::hint::black_box(VecDeque::<Row>::partition_point)(rows, predicate) } }
fn main(){std::hint::black_box(lower_bound as fn(&VecDeque<Row>, &u64)->usize);}

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[test]
fn wrapped_duplicate_and_unsigned_boundaries() {
    for rotation in 0..16 {
        let mut rows = VecDeque::with_capacity(16);
        for _ in 0..rotation { rows.push_back(Row { key: 0, opaque: [0;88] }); }
        for _ in 0..rotation { rows.pop_front(); }
        let keys = [0, 0, 1, 7, 7, 7, 1<<63, u64::MAX];
        for (i,key) in keys.into_iter().enumerate() {
            rows.push_back(Row { key, opaque: [i as u8;88] });
        }
        for query in [0,1,2,6,7,8,(1<<63)-1,1<<63,u64::MAX] {
            let expected = keys.iter().position(|k| *k >= query).unwrap_or(keys.len());
            assert_eq!(lower_bound(&rows, &query), expected);
        }
    }
    assert_eq!(lower_bound(&VecDeque::new(), &u64::MAX), 0);
    assert_eq!(size_of::<Row>(),96);
    assert_eq!(std::mem::offset_of!(Row,key),0);
}
