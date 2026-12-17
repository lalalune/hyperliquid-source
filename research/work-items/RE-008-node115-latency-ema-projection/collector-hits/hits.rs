use node115_latency_ema_projection::{Key, Row, Trackers};
use std::collections::BTreeSet;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct Hits<'a>(std::collections::btree_set::Iter<'a, Key>, &'a Trackers);
#[inline(never)]
fn hit(t: &mut &mut &Trackers, k: &Key) -> Option<Row> {
    t.project(k).unwrap()
}
impl Iterator for Hits<'_> {
    type Item = Row;
    #[inline]
    fn next(&mut self) -> Option<Row> {
        let mut capture = &mut self.1;
        self.0.find_map(|k| hit(&mut capture, k))
    }
}
#[inline(never)]
fn gather(i: impl Iterator<Item = Row>) -> Vec<Row> {
    i.collect()
}
#[no_mangle]
pub fn project_rows(keys: &BTreeSet<Key>, trackers: &Trackers) -> Vec<Row> {
    gather(Hits(keys.iter(), trackers))
}
fn main() {
    use node115_latency_ema_projection::Tracker;
    let call = std::hint::black_box(project_rows as fn(&BTreeSet<Key>, &Trackers) -> Vec<Row>);
    for n in [0, 1, 3, 4, 5, 8, 9, 16, 17, 20, 21, 32, 33, 64, 65, 127] {
        let keys = (0..=2 * n + 1).rev().map(|i| [i; 20]).collect();
        let t = Trackers::Tree(
            (1..=n)
                .map(|i| {
                    (
                        [2 * i; 20],
                        Tracker {
                            prefix: [0; 16],
                            numerator: i as f64,
                            denominator: 2.0,
                            tail: [0; 72],
                        },
                    )
                })
                .collect(),
        );
        let rows = call(&keys, &t);
        let library = t.collect_keys(&keys).unwrap();
        assert_eq!(rows, library);
        assert_eq!(rows.capacity(), library.capacity());
        assert_eq!(rows.len(), n as usize);
        for (i, row) in (1..=n).zip(&rows) {
            assert_eq!(row.key, [2 * i; 20]);
            assert_eq!(row.value, i as f64 / 2.0);
        }
        if n == 0 {
            assert_eq!(rows.capacity(), 0);
        }
        if (1..=4).contains(&n) {
            assert_eq!(rows.capacity(), 4);
        }
        if n > 4 {
            assert!(rows.capacity() >= n as usize);
        }
        println!(
            "keys {} hits {} capacity {}",
            keys.len(),
            n,
            rows.capacity()
        );
    }
}
