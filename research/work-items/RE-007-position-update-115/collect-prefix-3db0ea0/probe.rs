use node115_position_transition::ring::PositionRing;
use std::io::{self, Read, Write};
fn main() {
    let mut input = vec![];
    io::stdin().read_to_end(&mut input).unwrap();
    let mut data = input.as_slice();
    let mut out = io::stdout().lock();
    while !data.is_empty() {
        let size = usize::from_le_bytes(*data.first_chunk().unwrap());
        let image = &data[8..8 + size];
        data = &data[8 + size..];
        let ring = PositionRing::collect_tree(image, |node, size| {
            for x in [node, size] {
                out.write_all(&x.to_le_bytes()).unwrap();
            }
        })
        .unwrap();
        let (cap, head, len) = ring.shape();
        for x in [cap, head, len] {
            out.write_all(&x.to_le_bytes()).unwrap();
        }
        for e in ring.visits() {
            out.write_all(&e.key.to_le_bytes()).unwrap();
            out.write_all(&e.row.header).unwrap();
            for x in [
                e.row.size,
                e.row.adjustments[0],
                e.row.adjustments[1],
                e.row.adjustments[2],
                e.row.value as i64,
            ] {
                out.write_all(&x.to_le_bytes()).unwrap();
            }
            out.write_all(&e.row.tail).unwrap();
        }
        let mut bad = image.to_vec();
        bad[24..32].fill(255);
        assert!(PositionRing::collect_tree(&bad, |_, _| panic!()).is_err());
    }
}
