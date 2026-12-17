use node115_position_transition::{
    merge::Position,
    ring::{Entry, PositionRing},
};
fn main() {
    for cap in 0..=9usize {
        for head in 0..cap.max(1) {
            for n in 0..=cap {
                let mut slots = vec![
                    Entry {
                        key: 0,
                        row: Position {
                            header: [0; 16],
                            size: 0,
                            adjustments: [0; 3],
                            value: 0,
                            tail: [0; 8]
                        }
                    };
                    cap
                ];
                for j in 0..n {
                    let slot = &mut slots[(head + j) % cap];
                    slot.key = (1 << 63) - 5 + 2 * j as u64;
                    slot.row.size = j as i64 + 1;
                }
                for key in [0, u64::MAX]
                    .into_iter()
                    .chain(((1u64 << 63) - 6..).take(n * 2 + 1))
                {
                    let mut r = PositionRing::from_slots(slots.clone(), head, n).unwrap();
                    let idx = r.search(key).unwrap_or_else(|i| i);
                    let removed = r.remove(key).map_or(0, |p| p.size);
                    let (_, h, l) = r.shape();
                    print!("{cap} {head} {n} {key} {idx} {removed} {h} {l}");
                    for entry in r.visits() {
                        print!(" {} {}", entry.key, entry.row.size);
                    }
                    println!();
                }
            }
        }
    }
}
