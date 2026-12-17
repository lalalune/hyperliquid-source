use referral::index::{
    insert::{register, Outcome},
    vacant::Copies,
};
use std::collections::BTreeMap;
fn main() {
    let mut reward = [0; 192];
    reward[160] = 1;
    reward[168] = 3;
    reward[184] = 1;
    for cap in (1usize..=9).chain([64, 65]) {
        for n in 0..cap {
            if cap >= 64 && n + 1 != cap {
                continue;
            }
            for head in 0..cap {
                if cap >= 64 && ![0, 1, 31, 63].contains(&head) {
                    continue;
                }
                for pos in 0..=n {
                    let mut state = [0; 312];
                    let mut left = vec![0xdd; 104 * cap];
                    let mut right = vec![0xee; 48 * cap];
                    let mut m = BTreeMap::new();
                    let rev = cap - 1 - head;
                    for (base, id, h) in [(248, 1, head), (280, 2, rev)] {
                        state[base] = cap as u8;
                        state[base + 8] = id;
                        state[base + 16] = h as u8;
                        state[base + 24] = n as u8;
                    }
                    for i in 0..n {
                        let k = 2 * i as u8 + 1;
                        let x = (head + i) % cap * 104;
                        left[x..x + 104].fill(k);
                        let y = (rev + i) % cap * 48;
                        right[y..y + 48].fill(k);
                        let ptr = 10000 + i as u64;
                        m.insert(ptr, vec![k]);
                        for (j, word) in [1, ptr, 1].into_iter().enumerate() {
                            right[y + 8 * j..y + 8 * j + 8].copy_from_slice(&word.to_le_bytes());
                        }
                    }
                    let mut volume = vec![0; 56];
                    volume[8..16].copy_from_slice(&1000000u64.to_le_bytes());
                    m.extend([(1, left), (2, right), (3, volume)]);
                    let user = [2 * pos as u8; 20];
                    let key = char::from(2 * (n - pos) as u8).to_string();
                    let before = (n == 64).then(|| (state, m.clone()));
                    let result = register(
                        &mut state,
                        user,
                        &key,
                        Some(&reward),
                        &mut m,
                        Copies {
                            key: 1000,
                            value: 2000,
                        },
                    )
                    .unwrap();
                    if n >= 64 {
                        assert_eq!(result, Outcome::NeedsGrowthOrTree);
                        assert_eq!(before.as_ref().unwrap(), &(state, m.clone()));
                        println!("conversion");
                    } else {
                        assert!(matches!(
                            result,
                            Outcome::Reply(referral::RegistrationReply {
                                tag: 14,
                                error: None
                            })
                        ));
                        for byte in state[248..]
                            .iter()
                            .chain(&m[&1])
                            .chain(&m[&2])
                            .chain(&m[&1000])
                            .chain(&m[&2000])
                        {
                            print!("{byte:02x}");
                        }
                        println!();
                    }
                }
            }
        }
    }
}
