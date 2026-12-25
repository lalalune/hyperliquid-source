include!("../flat-request-insert-links/probe.rs");

// A second layout keeps allocation generic and supplies a wrong-stride control.
pub fn push_address(out: &mut Vec<[u8; 20]>, address: [u8; 20]) {
    out.push(address);
}

#[test]
fn full_rings() {
    fn row(id: u64) -> Row {
        Row {
            key: [id; 4],
            leading: [0; 5],
            nested: Nested::Flat(VecDeque::new()),
        }
    }
    for cap in 0..=12 {
        for head in 0..cap.max(1) {
            for position in 0..=cap {
                let mut rows = VecDeque::with_capacity(cap);
                rows.extend((0..cap as u64).map(row));
                for _ in 0..head {
                    let item = rows.pop_front().unwrap();
                    rows.push_back(item);
                }
                let mut expected: Vec<_> = rows.iter().map(|r| r.key[0]).collect();
                expected.insert(position, 99);
                assert_eq!(INSERT(&mut rows, position, row(99)).key, [99; 4]);
                assert_eq!(rows.capacity(), 4.max(2 * cap));
                assert!(rows.iter().map(|r| r.key[0]).eq(expected));
            }
        }
    }
}
