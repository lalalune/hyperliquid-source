use std::collections::BTreeMap;
use votes::{Voter, support::replace_tree_hit};

fn main() {
    let args: Vec<usize> = std::env::args()
        .skip(1)
        .map(|n| n.parse().unwrap())
        .collect();
    let mut cases = 0;
    for layout in args.chunks_exact(6) {
        let &[width, keys, values, stride, count, edges] = layout else {
            unreachable!()
        };
        for n in 1..=11 {
            let mut nodes = BTreeMap::new();
            let mut targets = Vec::new();
            for id in 1..=n + 2 {
                let root = id == 1;
                let len = if root { n } else { 11 };
                let mut node = vec![0; edges + if root { 8 * (n + 1) } else { 0 }];
                node[count..count + 2].copy_from_slice(&(len as u16).to_le_bytes());
                if root {
                    for child in 0..=n {
                        node[edges + 8 * child..][..8]
                            .copy_from_slice(&(child as u64 + 2).to_le_bytes());
                    }
                }
                for j in 0..len {
                    let key = &mut node[keys + j * width..][..width];
                    key.fill(0x55);
                    key[width - 2] = if root {
                        (21 * j + 20) as u8
                    } else {
                        (21 * (id - 2) + 10) as u8
                    };
                    key[width - 1] = (23 * j) as u8;
                    let voter = if width == 20 {
                        Voter::Key20((&*key).try_into().unwrap())
                    } else {
                        Voter::Key32((&*key).try_into().unwrap())
                    };
                    let pos = values + stride * j;
                    for b in 0..stride {
                        node[pos + b] = (b * 19 + j * 37 + id * 3) as u8;
                    }
                    targets.push((id as u64, pos, voter));
                }
                nodes.insert(id as u64, node);
            }
            for (id, pos, voter) in targets {
                let mut expected = nodes.clone();
                let slot = &mut expected.get_mut(&id).unwrap()[pos..pos + stride];
                let prior = slot.to_vec();
                let new = std::array::from_fn(|i| !prior[i]);
                slot.copy_from_slice(&new);
                let mut actual = nodes.clone();
                let old = replace_tree_hit(&mut actual, 1, 1, voter, new).unwrap();
                assert_eq!(old.as_slice(), prior);
                assert_eq!(actual, expected);
                cases += 1;
            }
        }
    }
    println!("tree cases passed {cases}");
}
