// MIT. Authored harness; std/alloc and the existing vendored allocator keep their licenses.
use std::collections::{VecDeque, vec_deque::IntoIter};
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct Value { words: [u32;6], flag: bool, tail: [u8;3] }
type Row = ([u8; 20], Value);
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[unsafe(no_mangle)]
#[inline(never)]
pub fn collect_rows(rows: IntoIter<Row>) -> Vec<Row> { rows.collect() }
fn row(n: usize) -> Row {
    let mut k = [0; 20];
    for (i, b) in k.iter_mut().enumerate() { *b = n.wrapping_mul(73).wrapping_add(i * 31) as u8; }
    (k, Value { words: std::array::from_fn(|i| (n as u32).wrapping_mul(0x1000101).wrapping_add(i as u32)),
      flag: n % 2 == 0, tail: [n as u8, (n >> 8) as u8, !(n as u8)] })
}
fn main() {
    assert_eq!(std::mem::size_of::<Row>(),48);
    assert_eq!(std::mem::align_of::<Row>(),4);
    let mut cases = 0; let mut wrapped = 0; let mut rows = 0;
    for capacity in [0, 1, 2, 3, 4, 5, 7, 8, 11, 16, 31, 32, 33, 63, 64, 65, 80, 128] {
        for head in 0..capacity.max(1) {
            for len in 0..=capacity {
                let mut q = VecDeque::with_capacity(capacity);
                assert_eq!(q.capacity(), capacity);
                // Rotate a full ring without reallocating, then shorten it from the back.
                for n in 0..capacity { q.push_back(row(n)); }
                for n in 0..head { q.pop_front(); q.push_back(row(capacity + n)); }
                q.truncate(len);
                let (a, b) = q.as_slices();
                let was_wrapped = !b.is_empty();
                let old_base = if was_wrapped { b.as_ptr() } else { a.as_ptr() } as usize;
                let got = collect_rows(std::hint::black_box(q.into_iter()));
                let expected: Vec<_> = (head..head + len).map(row).collect();
                assert_eq!(got, expected);
                assert_eq!(got.capacity(), len);
                if len > 0 { assert_ne!(got.as_ptr() as usize, old_base); }
                cases += 1; wrapped += was_wrapped as usize; rows += len;
            }
        }
    }
    // Partly consumed double-ended owning iterators retain only the live middle.
    for n in [1, 4, 7, 8, 31, 64, 65, 128] {
        for front in 0..=n {
            for back in 0..=n-front {
                let mut it: IntoIter<_> = (0..n).map(row).collect::<VecDeque<_>>().into_iter();
                for _ in 0..front { it.next(); }
                for _ in 0..back { it.next_back(); }
                let got = collect_rows(std::hint::black_box(it));
                assert_eq!(got, (front..n-back).map(row).collect::<Vec<_>>());
                assert_eq!(got.capacity(), n-front-back);
                cases += 1;
            }
        }
    }
    println!("PASS {cases} ownership/order cases; {wrapped} wrapped rings; {rows} full row comparisons");
}
