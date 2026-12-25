#[path = "../src/tree_leaf.rs"]
mod tree_leaf;
use node115_stake_predicate::Observation;
use tree_leaf::{InvalidTree, tree_leaf_predicate as evaluate};

fn snapshot(n: usize) -> ([u8; 32], [u8; 320]) {
    let mut header = [0; 32];
    header[7] = 128;
    header[9] = 16;
    header[24] = n as u8;
    let mut leaf = [0xff; 320];
    leaf[..8].fill(0);
    leaf[318..].copy_from_slice(&(n as u16).to_le_bytes());
    (header, leaf)
}

fn slot(leaf: &mut [u8; 320], i: usize, key: u8, weight: u64) {
    leaf[115 + 20 * i] = key;
    leaf[8 + 8 * i..16 + 8 * i].copy_from_slice(&weight.to_le_bytes());
}

fn query(k: u8) -> [u8; 20] {
    let mut q = [255; 20];
    q[19] = k;
    q
}

#[test]
fn tree_first_equal_and_wide_tie() {
    let (h, mut l) = snapshot(3);
    let third = u64::MAX / 3;
    slot(&mut l, 0, 127, third * 2);
    slot(&mut l, 1, 127, 1);
    slot(&mut l, 2, 128, third - 1);
    let run = |qs: &[[u8; 20]]| evaluate(&h, Some(&l), qs).unwrap();
    assert_eq!(
        run(&[query(126), query(127), query(129)]),
        Observation {
            selected_sum: third * 2,
            total_sum: u64::MAX,
            passes: false
        }
    );
    assert!(run(&[query(127), query(128)]).passes);
    assert_eq!(run(&[query(127); 2]).selected_sum, u64::MAX);
}

#[test]
fn every_leaf_size_and_query_byte() {
    for n in 0..=11 {
        let (h, mut l) = snapshot(n);
        let mut rows = Vec::new();
        for i in 0..n {
            let k = 120 + 2 * i as u8;
            let w = (i as u64 + 1) << 60;
            rows.push((k, w));
            slot(&mut l, i, k, w);
        }
        let clamp = |x: u128| x.min(u64::MAX as u128) as u64;
        let total = clamp(rows.iter().map(|r| r.1 as u128).sum());
        for k in 0..=255 {
            let b = rows.iter().find(|r| r.0 == k).map_or(0, |r| r.1);
            assert_eq!(
                evaluate(&h, Some(&l), &[query(k)]),
                Ok(Observation {
                    selected_sum: b,
                    total_sum: total,
                    passes: b as u128 > 2 * total as u128 / 3
                })
            );
        }
    }
}

#[test]
fn null_root_and_corrupt_images() {
    let (mut h, mut l) = snapshot(2);
    slot(&mut l, 0, 2, 4);
    slot(&mut l, 1, 1, 5);
    assert_eq!(evaluate(&h, Some(&l), &[]), Err(InvalidTree::Order));
    l[319] = 1;
    assert_eq!(evaluate(&h, Some(&l), &[]), Err(InvalidTree::Count));
    l[319] = 0;
    h[24] = 1;
    assert_eq!(evaluate(&h, Some(&l), &[]), Err(InvalidTree::Count));
    let (big, too_many) = snapshot(12);
    assert_eq!(
        evaluate(&big, Some(&too_many), &[]),
        Err(InvalidTree::Count)
    );
    h[16] = 1;
    assert_eq!(evaluate(&h, Some(&l), &[]), Err(InvalidTree::Height));
    assert_eq!(evaluate(&h, None, &[]), Err(InvalidTree::Root));
    h[9] = 0;
    assert_eq!(evaluate(&h, None, &[]), Err(InvalidTree::Count));
    h[24] = 0;
    assert_eq!(
        evaluate(&h, None, &[query(2)]),
        Ok(Observation {
            selected_sum: 0,
            total_sum: 0,
            passes: false
        })
    );
    h[0] = 1;
    assert_eq!(evaluate(&h, None, &[]), Err(InvalidTree::NotTree));
}
