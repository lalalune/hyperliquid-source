use node115_oracle_nested_keys::{
    Map,
    native_filter::{Child, Value, Walk},
};

fn map<K: Ord, V>(tree: bool, rows: impl Iterator<Item = (K, V)>) -> Map<K, V> {
    if tree {
        return Map::Tree(rows.collect());
    }
    let mut v: Vec<_> = rows.collect();
    v.rotate_right(6);
    let mut q = std::collections::VecDeque::from(v);
    // Move the physical head while preserving logical order.
    for _ in 0..6 {
        let x = q.pop_front().unwrap();
        q.push_back(x)
    }
    assert!(!q.as_slices().1.is_empty());
    Map::Ring(q)
}
fn main() {
    for m in 0u32..64 {
        let rows = || {
            map(
                m & 8 != 0,
                (0..13u64).map(|k| {
                    (
                        k,
                        Value {
                            prefix: [!k; 2],
                            selection: if k % 6 == 0 { u64::MAX } else { k },
                            suffix: [!k; 8],
                        },
                    )
                }),
            )
        };
        let inner = rows();
        let outer = map(m & 16 != 0, (2..15).map(|i| ([i; 20], rows())));
        let wanted = if m & 32 != 0 { 17 } else { u64::MAX };
        let mut w = Walk::new(
            (m & 2 != 0).then_some(&outer),
            &wanted,
            (m & 1 != 0).then(|| Child::new([1; 20], &inner, &1)),
            (m & 4 != 0).then(|| Child::new([15; 20], &inner, &11)),
        );
        print!("{m}");
        for r in w.by_ref() {
            assert_eq!(r.address, [r.address[0]; 20]);
            print!(" {}/{}", r.address[0], r.key);
        }
        assert_eq!(w.next(), None);
        println!(" end end");
    }
}
