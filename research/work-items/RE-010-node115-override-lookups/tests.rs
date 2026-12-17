use super::*;
use std::mem::{offset_of, size_of};

fn user(index: &str) -> User {
    let value: u8 = index.parse().unwrap();
    let mut bytes = std::array::from_fn(|i| i as u8);
    bytes[0] = if value < 64 { 0x80 } else { 0xfe };
    bytes[19] = value % 64 * 3;
    bytes
}

#[test]
fn layout() {
    assert_eq!(offset_of!(Exchange, rows), 0xa18);
    assert_eq!(size_of::<Map>(), 32);
    assert_eq!(size_of::<Record>(), 0xb8);
    assert_eq!(offset_of!(Record, target), 0xa0);
    type Row = (User, Record);
    assert_eq!(size_of::<Row>(), 0xd0);
    assert_eq!(offset_of!(Row, 0), 0);
    assert_eq!(offset_of!(Row, 1), 0x18);
    assert_eq!(size_of::<Option<User>>(), 21);
}

#[test]
fn concrete_lookups() {
    let mut counts = [0_usize; 3];
    for row in include_str!("vectors.tsv").lines().skip(1) {
        let [layout, head, keys, _, targets, query, resolved, _, _] =
            row.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let mut entries = keys
            .split_terminator(',')
            .zip(targets.split_terminator(','))
            .map(|(k, v)| {
                (
                    user(k),
                    Record {
                        opaque: Cell::new([0xa5; 0xa0]),
                        target: user(v),
                    },
                )
            });
        let rows = match layout {
            "tree" => {
                counts[0] += 1;
                Map::Tree(entries.collect())
            }
            "ring" => {
                let n = keys.split_terminator(',').count();
                let mut ring = VecDeque::with_capacity(n + 1);
                let head: usize = head.parse().unwrap();
                if head != 0 {
                    assert_eq!(head, n);
                    ring.push_front(entries.next().unwrap());
                }
                ring.extend(entries);
                assert_eq!(ring.capacity(), n + 1);
                assert_eq!(ring.as_slices().0.len(), if head == 0 { n } else { 1 });
                counts[1 + usize::from(head != 0)] += 1;
                Map::Ring(ring)
            }
            _ => panic!("unexpected layout"),
        };
        let exchange = Exchange {
            prefix: [0; 0xa18],
            rows,
        };
        let answer = resolve(&exchange, &Cell::new(user(query)));
        assert_eq!(answer, (resolved != "-").then(|| user(resolved)), "{row}");
    }
    assert_eq!(counts, [389, 389, 348]);
}
