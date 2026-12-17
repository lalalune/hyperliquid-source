use node115_position_transition::{
    merge::Position,
    physical::Storage,
    ring::{Entry, PositionRing},
};
use std::io::{self, Read, Write};
fn ring(buf: &mut &[u8]) -> PositionRing {
    let n = buf[0] as usize;
    let head = buf[1] as usize;
    *buf = &buf[2..];
    let mut slots = Vec::new();
    for _ in 0..n {
        let b = &buf[..72];
        let word = |i| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        slots.push(Entry {
            key: word(0),
            row: Position {
                header: b[8..24].try_into().unwrap(),
                size: word(24) as i64,
                adjustments: [word(32) as i64, word(40) as i64, word(48) as i64],
                value: word(56),
                tail: b[64..].try_into().unwrap(),
            },
        });
        *buf = &buf[72..];
    }
    slots.rotate_right(head);
    PositionRing::from_slots(slots, head, n).unwrap()
}
fn main() {
    use node115_position_transition::merge::Saturation::*;
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut buf = data.as_slice();
    let mut out = io::stdout().lock();
    while !buf.is_empty() {
        let n = u64::from_le_bytes(*buf.first_chunk().unwrap()) as usize;
        let dst = Storage::Tree(buf[8..8 + n].to_vec());
        buf = &buf[8 + n..];
        let storage = dst
            .combine_ring(ring(&mut buf), |key, event| {
                out.write_all(&key.to_le_bytes()).unwrap();
                out.write_all(&[match event {
                    Value => 0,
                    GrossSize => 1,
                    Size => 2,
                    Adjustment(i) => 3 + i as u8,
                }])
                .unwrap();
            })
            .unwrap();
        match storage {
            Storage::Tree(image) => out.write_all(&image).unwrap(),
            Storage::Ring { rows, active } => {
                for n in [
                    rows.shape().0,
                    rows.shape().1,
                    rows.shape().2,
                    active as usize,
                ] {
                    out.write_all(&n.to_le_bytes()).unwrap();
                }
                for e in rows.visits() {
                    out.write_all(&e.key.to_le_bytes()).unwrap();
                    out.write_all(&e.row.header).unwrap();
                    for n in [
                        e.row.size,
                        e.row.adjustments[0],
                        e.row.adjustments[1],
                        e.row.adjustments[2],
                        e.row.value as i64,
                    ] {
                        out.write_all(&n.to_le_bytes()).unwrap();
                    }
                    out.write_all(&e.row.tail).unwrap();
                }
            }
        }
    }
}
