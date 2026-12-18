//! Model the poll result as consumed at both collection sites.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
include!("source.rs");

#[repr(C)]
struct Row {
    present: u32,
    item: Item,
}

// Boundary adapter only. The actual poll can leave the inactive payload
// uninitialized. The two word loads in the collector require tag one.
#[inline(never)]
fn read<I: Iterator<Item = Item>>(i: &mut I) -> Row {
    match rollover(i) {
        Some(item) => Row { present: 1, item },
        None => Row {
            present: 0,
            item: (0, 0),
        },
    }
}

struct Orders<I>(I);
impl<I: Iterator<Item = Item>> Iterator for Orders<I> {
    type Item = Item;
    #[inline(always)]
    fn next(&mut self) -> Option<Item> {
        let row = read(&mut self.0);
        if row.present == 1 {
            Some(row.item)
        } else {
            None
        }
    }
}

fn take<I: Iterator<Item = Item>>(it: I) -> Vec<Item> {
    Orders(it).collect()
}

pub fn batch<'a>(
    rows: Vec<Descriptor<'a>>,
    meta: &'a Vec<[u64; 4]>,
    owner: &'a Address,
    context: &'a u64,
) -> Vec<Item> {
    take(stream(rows, meta, owner, context))
}
fn main() {
    black_box(root as *const ());
    black_box(batch as *const ());
    black_box(Vec::<[usize; 4]>::reserve as fn(&mut Vec<[usize; 4]>, usize));
}

#[test]
fn result_and_capacity() {
    assert_eq!(std::mem::size_of::<Row>(), 24);
    assert_eq!(std::mem::offset_of!(Row, item), 8);
    for count in [0, 1, 3, 4, 5, 16, 17] {
        let it = (0..count).map(|i| (i % 2, i as u64));
        let items = take(it.clone());
        assert!(items.iter().copied().eq(it));
        if count <= 4 {
            assert_eq!(items.capacity(), if count == 0 { 0 } else { 4 })
        }
    }
}
