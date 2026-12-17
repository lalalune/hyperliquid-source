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
    let mut m = BTreeMap::from([(3, volume)]);
    let mut state = [0; 312];
    state[256] = 8;
    state[288] = 8;
    fn pair(i: u64) -> ([u8; 20], String) {
        let mut user = [0; 20];
        user[..8].copy_from_slice(&i.to_be_bytes());
        (user, format!("p{:03}", 999 - i))
    }
    for i in 0..900u64 {
        let (user, key) = pair(i);
        let copies = Copies {
            key: 10000 + i * 16,
            value: 10008 + i * 16,
        };
        let plan = TreeStorage {
            address: if i == 64 {
                [30, 31, 32, 33, 34, 35, 36]
            } else {
                core::array::from_fn(|j| 3000 + 7 * i + j as u64)
            },
            code: if i == 64 {
                [40, 41, 42, 43, 44, 45, 46]
            } else {
                core::array::from_fn(|j| 30000 + 7 * i + j as u64)
            },
            split: [Some(500 + 2 * i), Some(501 + 2 * i)],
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
        };
        assert_eq!(
            reply,
            Ok(Outcome::Reply(RegistrationReply {
                tag: 14,
                error: None
            }))
        );
        if i < 64 {
            continue;
        }
        for (side, offset) in [(0, 256), (1, 288)] {
            let height = state[offset + 8];
            if height == 3 && before.0[offset + 8] == 2 {
                for alias in [false, true] {
                    let mut bad = plan;
                    let reserve = if side == 0 {
                        &mut bad.address
                    } else {
                        &mut bad.code
                    };
                    reserve[2] = if alias { reserve[0] } else { 0 };
                    let (mut h, mut heap) = before.clone();
                    let result =
                        register_with_trees(&mut h, user, &key, Some(&reward), &mut heap, bad);
                    assert_eq!(
                        result,
                        if alias {
                            Err(SnapshotError::InvalidLayout)
                        } else {
                            Ok(Outcome::NeedsGrowthOrTree)
                        }
                    );
                    assert_eq!((h, heap), before);
                }
                let (mut h, mut heap) = before.clone();
                let base = if side == 0 { 30 } else { 40 };
                let field = if side == 0 { 0x370 } else { 0 };
                heap.get_mut(&base).unwrap()[field] ^= 1;
                let damaged = heap.clone();
                assert_eq!(
                    register_with_trees(&mut h, user, &key, Some(&reward), &mut heap, plan),
                    Err(SnapshotError::InvalidLayout)
                );
                assert_eq!((h, heap), (before.0, damaged));
            }
            let mut id = u64::from_le_bytes(state[offset..offset + 8].try_into().unwrap());
            let size = if side == 0 { 0x458 } else { 0x1f0 };
            print!("{i} {side}");
            for level in (0..=height).rev() {
                let v = &m[&id];
                let n = u16::from_le_bytes(v[size - 2..size].try_into().unwrap()) as usize;
                print!(" {n}");
                if level > 0 {
                    let at = if side == 0 { size + 8 * n } else { size };
                    id = u64::from_le_bytes(v[at..at + 8].try_into().unwrap());
                }
            }
            println!();
        }
    }
    let view = m.iter().map(|(&id, v)| (id, v.as_slice())).collect();
    for i in 0..900 {
        let (user, key) = pair(i);
        assert!(
            referral::index::lookup_referrer(&state[248..], &view, &user)
                .unwrap()
                .occupied
        );
        assert!(
            referral::index::lookup_code(&state[280..], &view, &key)
                .unwrap()
                .occupied
        );
    }
}
