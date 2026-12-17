use node115_position_transition::{
    merge::Position,
    physical::Storage,
    ring::{Entry, PositionRing},
    tree,
};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let fields: Vec<usize> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [n, c, m, d, shift, kind] = fields[..] else {
            panic!()
        };
        let input = |len: usize, cap: usize, offset: usize, is_tree: bool| {
            let mut slots: Vec<_> = (0..cap)
                .map(|i| Entry {
                    key: (offset + i) as u64,
                    row: Position {
                        header: [0; 16],
                        size: 0,
                        adjustments: [0; 3],
                        value: 0,
                        tail: [0; 8],
                    },
                })
                .collect();
            if is_tree {
                return Storage::Tree(
                    tree::bulk_from_sorted(
                        &slots[..len]
                            .iter()
                            .map(|e| (e.key, [0; 64]))
                            .collect::<Vec<_>>(),
                        0,
                    )
                    .unwrap(),
                );
            }
            let head = cap.saturating_sub(1);
            slots.rotate_right(head);
            Storage::Ring {
                rows: PositionRing::from_slots(slots, head, len).unwrap(),
                active: 0,
            }
        };
        let dst = input(n, c, 0, kind & 1 != 0);
        let src = input(m, d, shift, kind & 2 != 0);
        let result = dst
            .combine_with_releases(
                src,
                |_, _| panic!(),
                |_, _, _| {},
                |owner, size| print!("{owner:?}={size} "),
            )
            .unwrap();
        let len = match result {
            Storage::Ring { rows, .. } => rows.shape().2,
            Storage::Tree(t) => u64::from_le_bytes(t[24..32].try_into().unwrap()) as usize,
        };
        println!("{len}");
    }
}
