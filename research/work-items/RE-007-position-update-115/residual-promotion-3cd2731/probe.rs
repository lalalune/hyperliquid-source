use node115_position_transition::{
    CombinedRows,
    merge::Position,
    ring::{Entry, PositionRing},
};
fn entry(key: u64, size: i64) -> Entry {
    let b = key as u8;
    Entry {
        key,
        row: Position {
            header: std::array::from_fn(|i| b.wrapping_add(i as u8)),
            size,
            adjustments: [-1, key as i64, i64::MIN],
            value: key ^ 33,
            tail: [b; 8],
        },
    }
}
fn main() {
    for n in [0usize, 1, 60, 61, 62, 63, 64] {
        for len in 0..=5 {
            for head in 0..6 {
                for count in [0, 17, u64::MAX - 1, u64::MAX] {
                    let mut dst: Vec<_> = (0..70).map(|i| entry(2 * i + 2, 1)).collect();
                    dst.rotate_right(49);
                    let mut src: Vec<_> = [0, 3, 7, 101, u64::MAX - 2, u64::MAX]
                        .into_iter()
                        .zip([0, -1, i64::MIN, 1, 0, 42])
                        .map(|(k, s)| entry(k, s))
                        .collect();
                    src.rotate_right(head);
                    let (out, c) = PositionRing::from_slots(dst, 49, n).unwrap().combine_rings(
                        PositionRing::from_slots(src, head, len).unwrap(),
                        count,
                        |_, _| panic!(),
                    );
                    print!(
                        "{n} {len} {head} {count} {c} {} ",
                        matches!(out, CombinedRows::Tree(_)) as u8
                    );
                    let rows: Vec<_> = match out {
                        CombinedRows::Ring(r) => r.visits().copied().collect(),
                        CombinedRows::Tree(t) => {
                            t.into_iter().map(|(key, row)| Entry { key, row }).collect()
                        }
                    };
                    for e in rows {
                        let p = e.row;
                        for b in e
                            .key
                            .to_le_bytes()
                            .into_iter()
                            .chain(p.header)
                            .chain(p.size.to_le_bytes())
                            .chain(p.adjustments.into_iter().flat_map(i64::to_le_bytes))
                            .chain(p.value.to_le_bytes())
                            .chain(p.tail)
                        {
                            print!("{b:02x}");
                        }
                    }
                    println!();
                }
            }
        }
    }
}
