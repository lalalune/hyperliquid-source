use node115_position_transition::physical::Storage;
use std::io::{self, Read, Write};
fn main() {
    use node115_position_transition::merge::Saturation::*;
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut buf = data.as_slice();
    let mut out = io::stdout().lock();
    while !buf.is_empty() {
        let n = u64::from_le_bytes(*buf.first_chunk().unwrap()) as usize;
        let dst = if n == 0 {
            Storage::Ring {
                rows: node115_position_transition::ring::PositionRing::from_slots(vec![], 0, 0)
                    .unwrap(),
                active: 0,
            }
        } else {
            Storage::Tree(buf[8..8 + n].to_vec())
        };
        buf = &buf[8 + n..];
        let m = u64::from_le_bytes(*buf.first_chunk().unwrap()) as usize;
        let src = Storage::Tree(buf[8..8 + m].to_vec());
        buf = &buf[8 + m..];
        let storage = dst
            .combine_with_tree_releases(
                src,
                |key, event| {
                    eprintln!("Hit {key}");
                    out.write_all(&key.to_le_bytes()).unwrap();
                    out.write_all(&[match event {
                        Value => 0,
                        GrossSize => 1,
                        Size => 2,
                        Adjustment(i) => 3 + i as u8,
                    }])
                    .unwrap();
                },
                |owner, node, size| eprintln!("{owner:?} {node} {size}"),
            )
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
