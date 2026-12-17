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
                    let e = Entry {
                        key,
                        row: Position {
                            header: [1; 16],
                            size: -5,
                            adjustments: [6, 7, 8],
                            value: 9,
                            tail: [10; 8],
                        },
                    };
                    let old = r.upsert(e).unwrap().map_or(0, |x| x.size);
                    let (c, h, l) = r.shape();
                    print!("{cap} {head} {n} {key} {old} {c} {h} {l}");
                    for item in r.visits() {
                        let p = item.row;
                        print!(
                            " {} {} {} {} {} {} {} {} {}",
                            item.key,
                            u64::from_le_bytes(p.header[..8].try_into().unwrap()),
                            u64::from_le_bytes(p.header[8..].try_into().unwrap()),
                            p.size,
                            p.adjustments[0],
                            p.adjustments[1],
                            p.adjustments[2],
                            p.value,
                            u64::from_le_bytes(p.tail)
                        );
                    }
                    println!();
                }
            }
        }
    }
}
