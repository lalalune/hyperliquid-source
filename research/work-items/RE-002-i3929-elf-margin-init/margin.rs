#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{btree_map::Entry, BTreeMap, VecDeque};
use std::num::NonZeroU8;
use std::sync::LazyLock;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Only the zero key and this row's None case are used in the initializer.
#[repr(C)]
struct Row {
    first: Option<u64>,
    deduction: u64,
    leverage: NonZeroU8,
}

enum Table {
    Small(VecDeque<(u64, Row)>),
    Large(BTreeMap<u64, Row>),
}

#[inline(never)]
fn convert(mut rows: Vec<(u64, Row)>) -> Table {
    rows.sort_by_key(|x| x.0);
    rows.dedup_by(|a, b| {
        if a.0 != b.0 {
            return false;
        }
        std::mem::swap(&mut a.1, &mut b.1);
        true
    });
    if rows.len() > 64 {
        Table::Large(rows.into_iter().collect())
    } else {
        let mut q = VecDeque::from(rows);
        q.shrink_to_fit();
        Table::Small(q)
    }
}

static BUILTINS: LazyLock<[Table; 256]> = LazyLock::new(|| {
    let mut tables = [const { Table::Small(VecDeque::new()) }; 256];
    for id in 1..256usize {
        let mut m = BTreeMap::new();
        if let Entry::Vacant(e) = m.entry(0u64) {
            e.insert(Row {
                first: None,
                deduction: 0,
                leverage: NonZeroU8::new(id as u8).unwrap(),
            });
        }
        tables[id] = convert(m.into_iter().collect());
    }
    tables
});

// Retain generic uses so the optimizer sees more than the empty-tree path.
fn more(m: &mut BTreeMap<u64, Row>, k: u64, v: Row) {
    #[cfg(any(paired, drivers))]
    m.insert(k, v);
    #[cfg(not(any(paired, drivers)))]
    m.entry(k).or_insert(v);
}

#[cfg(paired)]
fn grow(a: BTreeMap<u8, u8>) -> Vec<(u8, u8)> {
    a.into_iter().collect()
}

#[cfg(not(paired))]
fn grow(a: &mut Vec<u64>, b: u64) {
    a.push(b);
}

fn main() {
    std::hint::black_box((&*BUILTINS, more as *const (), grow as *const ()));
}
