use node115_oracle_nested_keys::{
    Map, Outer,
    native_filter::{Row, Value, Walk},
};
use std::collections::VecDeque;

// The observed prefix releases the immutable borrow before the first call.
fn dispatch(
    groups: &mut Outer<Value>,
    selection: u64,
    a: u64,
    b: u64,
    mut visit: impl FnMut(&mut Outer<Value>, Row, u64, u64, u64),
) {
    let rows: Vec<_> = Walk::new(Some(groups), &selection, None, None).collect();
    for row in rows {
        visit(groups, row, (1 << 63) + 1, a, b);
    }
}

fn map<K: Ord, V>(rows: Vec<(K, V)>, ring: bool) -> Map<K, V> {
    if !ring {
        return Map::Tree(rows.into_iter().collect());
    }
    let mut q = VecDeque::from(rows);
    if q.len() > 1 {
        q.rotate_right(1);
        let first = q.pop_front().unwrap();
        q.push_back(first);
    }
    Map::Ring(q)
}

fn main() {
    for n in [0, 1, 2, 5, 11] {
        for mask in 0..16 {
            let mut groups = map(
                (1..=n)
                    .map(|i| {
                        let rows = (0..7)
                            .map(|k| {
                                (
                                    k,
                                    Value {
                                        prefix: [0; 2],
                                        selection: if k % 2 == 0 { u64::MAX } else { 0 },
                                        suffix: [0; 8],
                                    },
                                )
                            })
                            .collect();
                        (
                            std::array::from_fn(|j| i + j as u8),
                            map(rows, (mask ^ i) & 2 != 0),
                        )
                    })
                    .collect(),
                mask & 1 != 0,
            );
            let wanted = [0, u64::MAX, 1, 1 << 63][usize::from(mask >> 2)];
            print!("{n} {mask} ");
            dispatch(&mut groups, wanted, 123, 456, |groups, row, tag, a, b| {
                *groups = Map::Ring(VecDeque::new());
                for byte in row.address {
                    print!("{byte:02x}");
                }
                print!("/{}/{tag}/{a}/{b} ", row.key);
            });
            println!();
        }
    }
}
