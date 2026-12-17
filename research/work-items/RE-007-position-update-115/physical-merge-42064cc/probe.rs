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
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut buf = bytes.as_slice();
    let mut out = io::stdout().lock();
    while !buf.is_empty() {
        let active = u64::from_le_bytes(buf[..8].try_into().unwrap());
        buf = &buf[8..];
        let dst = ring(&mut buf);
        let src = ring(&mut buf);
        let Storage::Tree(image) = dst.combine_physical(src, active, |_, _| panic!()).unwrap()
        else {
            panic!()
        };
        out.write_all(&image).unwrap();
    }
}
