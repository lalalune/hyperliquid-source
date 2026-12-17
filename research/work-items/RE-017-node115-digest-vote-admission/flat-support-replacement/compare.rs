use votes::{Voter, support::replace_flat_hit};
fn main() {
    let args: Vec<usize> = std::env::args()
        .skip(1)
        .map(|n| n.parse().unwrap())
        .collect();
    let mut cases = 0;
    for layout in args.chunks_exact(4) {
        let &[key, stride, offset, size] = layout else {
            unreachable!()
        };
        for cap in [1, 2, 3, 7, 31, 32, 63, 64] {
            for head in 0..cap {
                for rank in 0..cap {
                    let mut rows: Vec<u8> =
                        (0..cap * stride).map(|i| (i * 71 + 11) as u8).collect();
                    let start = ((rank + head) % cap) * stride;
                    let k = &rows[start..start + key];
                    let voter = if key == 20 {
                        Voter::Key20(k.try_into().unwrap())
                    } else {
                        Voter::Key32(k.try_into().unwrap())
                    };
                    let mut expected = rows.clone();
                    let slot = &mut expected[start + offset..start + offset + size];
                    let old = slot.to_vec();
                    let new = std::array::from_fn(|i| !old[i]);
                    slot.copy_from_slice(&new);
                    assert_eq!(
                        replace_flat_hit(&mut rows, head, cap, rank, voter, new)
                            .unwrap()
                            .as_slice(),
                        old
                    );
                    assert_eq!(rows, expected);
                    cases += 1;
                }
            }
        }
    }
    println!("flat cases passed {cases}");
}
