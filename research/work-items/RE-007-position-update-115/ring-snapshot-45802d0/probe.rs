use node115_position_transition::{
    merge::Position,
    ring::{Entry, PositionRing},
};
fn main() {
    for cap in 0..=12usize {
        for head in 0..cap.max(1) {
            for len in 0..=cap {
                let slots = (0..cap as u64)
                    .map(|i| Entry {
                        key: i * 9 + 100 + 1,
                        row: Position {
                            header: [
                                (i * 9 + 100 + 2).to_le_bytes(),
                                (i * 9 + 100 + 3).to_le_bytes(),
                            ]
                            .concat()
                            .try_into()
                            .unwrap(),
                            size: (i * 9 + 100 + 4) as i64,
                            adjustments: [5, 6, 7].map(|k| (i * 9 + 100 + k) as i64),
                            value: i * 9 + 100 + 8,
                            tail: (i * 9 + 100 + 9).to_le_bytes(),
                        },
                    })
                    .collect();
                let ring = PositionRing::from_slots(slots, head, len).unwrap();
                let copy = ring.snapshot();
                assert_eq!(copy.shape(), (len, 0, len));
                assert!(copy.visits().eq(ring.visits()));
                print!("{cap} {head} {len}");
                for e in copy.visits() {
                    let r = e.row;
                    print!(
                        " {} {} {} {} {} {} {} {} {}",
                        e.key,
                        u64::from_le_bytes(r.header[..8].try_into().unwrap()),
                        u64::from_le_bytes(r.header[8..].try_into().unwrap()),
                        r.size,
                        r.adjustments[0],
                        r.adjustments[1],
                        r.adjustments[2],
                        r.value,
                        u64::from_le_bytes(r.tail)
                    );
                }
                println!();
            }
        }
    }
}
