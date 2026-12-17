#[path = "../../../src/node115-validator-unregister/tree_history.rs"]
mod tree_history;
use node115_validator_unregister::*;
fn put(buf: &mut [u8], at: usize, n: u64) {
    buf[at..at + 8].copy_from_slice(&n.to_le_bytes());
}
fn header(root: u64, height: u64, len: u64) -> [u8; 32] {
    let mut h = [0; 32];
    for (i, v) in [1 << 63, root, height, len].iter().enumerate() {
        put(&mut h, 8 * i, *v);
    }
    h
}
fn main() {
    use tree_history::{last_key, InvalidHistory::*};
    assert_eq!(
        last_key(&header(0, u64::MAX, u64::MAX), |_| panic!()),
        Ok(0)
    );
    assert_eq!(last_key(&[0; 32], |_| panic!()), Err(NotTree));
    let mut short = vec![0; 0x37b];
    assert_eq!(last_key(&header(1, 0, 0), |_| Some(&short)), Err(Bounds));
    short.push(0);
    assert_eq!(last_key(&header(1, 1, 0), |_| Some(&short)), Err(Bounds));
    short[0x37a] = 12;
    assert_eq!(last_key(&header(1, 0, 0), |_| Some(&short)), Err(Bounds));
    assert_eq!(last_key(&header(1, 0, 0), |_| None), Err(Bounds));
    let node = vec![0; 0x388];
    assert_eq!(last_key(&header(1, 1, 0), |_| Some(&node)), Err(Bounds));
    let mut cases = 0;
    for height in 0..=17usize {
        for count in 0..=11usize {
            for leaf_count in 0..=11usize {
                for key in [0, 1, 1 << 63, u64::MAX] {
                    let mut nodes = vec![vec![0xcd; 0x3e0]; height + 1];
                    for (i, node) in nodes.iter_mut().enumerate() {
                        let n = if i == height {
                            leaf_count
                        } else {
                            (count + i) % 12
                        };
                        node[0x37a..0x37c].copy_from_slice(&(n as u16).to_le_bytes());
                        // Other edges and keys are decoys, never resolved as valid nodes.
                        if i < height {
                            put(node, 0x380 + 8 * n, (i + 2) as u64);
                        } else if n > 0 {
                            put(node, 8 * n, key);
                        }
                    }
                    let h = header(1, height as u64, 0); // Native tree branch ignores global len.
                    let actual =
                        last_key(&h, |p| nodes.get(p as usize - 1).map(Vec::as_slice)).unwrap();
                    let mut state = State::default();
                    state.validators.insert(
                        [3; 20],
                        Validator {
                            related_key: [4; 20],
                            payload: vec![9],
                        },
                    );
                    state.history.push(HistoryRow {
                        key: actual,
                        payload: vec![],
                    });
                    state.followups.insert(
                        [4; 20],
                        Followup {
                            history_key: 99,
                            action_key: [8; 20],
                        },
                    );
                    assert_eq!(unregister(&mut state, [3; 20]), Status::Accepted);
                    assert_eq!(state.followups[&[4; 20]].history_key, actual);
                    assert_eq!(state.followups[&[4; 20]].action_key, [3; 20]);
                    assert!(state.validators.is_empty());
                    assert!(state.related_keys.contains(&[4; 20]));
                    println!("{height} {count} {leaf_count} {key} {actual}");
                    cases += 1;
                }
            }
        }
    }
    eprintln!("{cases} tree snapshot + unregister cases; 7 adapter boundary controls passed");
}
