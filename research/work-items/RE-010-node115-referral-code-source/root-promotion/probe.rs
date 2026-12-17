use referral::index::{
    insert::{
        register_with_buffers,
        threshold::{register_with_trees, TreeStorage},
        Outcome,
    },
    vacant::Copies,
};
use referral::{volume::SnapshotError, RegistrationReply};
use std::collections::BTreeMap;
fn main() {
    let mut reward = [0; 192];
    reward[160] = 1;
    reward[168] = 3;
    reward[184] = 1;
    let mut volume = vec![0; 56];
    volume[8..16].copy_from_slice(&1000000u64.to_le_bytes());
    for mode in 0..5 {
        let mut m = BTreeMap::from([(3, volume.clone())]);
        let mut state = [0; 312];
        state[256] = 8;
        state[288] = 8;
        for i in 0..150u64 {
            let (x, y) = match mode {
                0 => (i, 200 - i),
                1 => (200 - i, i),
                2 => (i, i),
                3 => (200 - i, 200 - i),
                _ => (37 * i % 211, 83 * i % 211),
            };
            let user = [x as u8; 20];
            let key = format!("p{y:03}");
            let copies = Copies {
                key: 10000 + i * 16,
                value: 10008 + i * 16,
            };
            let plan = TreeStorage {
                address: if i == 64 {
                    [30, 31, 32, 33, 34, 35, 36]
                } else {
                    [3000 + i * 4, 3001 + i * 4, 0, 0, 0, 0, 0]
                },
                code: if i == 64 {
                    [40, 41, 42, 43, 44, 45, 46]
                } else {
                    [3002 + i * 4, 3003 + i * 4, 0, 0, 0, 0, 0]
                },
                split: [Some(500 + i * 2), Some(501 + i * 2)],
                copies,
            };
            let before = (state, m.clone());
            let reply = if i < 64 {
                register_with_buffers(
                    &mut state,
                    user,
                    &key,
                    Some(&reward),
                    &mut m,
                    copies,
                    [Some(16), Some(24)],
                )
            } else {
                register_with_trees(&mut state, user, &key, Some(&reward), &mut m, plan)
            }
            .unwrap();
            if reply == Outcome::NeedsGrowthOrTree {
                assert!(i > 65, "row {} unexpectedly unsupported", i + 1);
                assert_eq!((state, m), before);
                println!("stop {mode} {i}");
                break;
            }
            assert_eq!(
                reply,
                Outcome::Reply(RegistrationReply {
                    tag: 14,
                    error: None
                })
            );
            if i >= 64 {
                for (offset, old) in [(256, 30), (288, 40)] {
                    if state[offset + 8] == 2 && before.0[offset + 8] == 1 {
                        let mut alias = plan;
                        if old == 30 {
                            alias.address[1] = old;
                        } else {
                            alias.code[1] = old;
                        }
                        let (mut h, mut heap) = before.clone();
                        assert_eq!(
                            register_with_trees(
                                &mut h,
                                user,
                                &key,
                                Some(&reward),
                                &mut heap,
                                alias
                            ),
                            Err(SnapshotError::InvalidLayout)
                        );
                        assert_eq!((h, heap), before);
                    }
                }
                let mut bad = plan;
                bad.copies.key = 10000;
                let (mut old, mut mem) = before.clone();
                assert_eq!(
                    register_with_trees(&mut old, user, &key, Some(&reward), &mut mem, bad),
                    Err(SnapshotError::InvalidLayout)
                );
                assert_eq!((old, mem), before);
                for (u, k, e) in [(user, "new", 0xa8), ([254; 20], key.as_str(), 0xa7)] {
                    let saved = (state, m.clone());
                    assert_eq!(
                        register_with_trees(&mut state, u, k, Some(&reward), &mut m, plan),
                        Ok(Outcome::Reply(RegistrationReply {
                            tag: 15,
                            error: Some(e)
                        }))
                    );
                    assert_eq!((state, m.clone()), saved);
                }
                print!("{mode} {i} ");
                for b in &state[248..] {
                    print!("{b:02x}")
                }
                for (&id, v) in m.range(4..) {
                    print!("{id:016x}");
                    for b in v {
                        print!("{b:02x}")
                    }
                }
                println!();
                if state[264] == 2 || state[296] == 2 {
                    break;
                }
            }
        }
    }
}
