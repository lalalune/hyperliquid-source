use referral::{
    index::{
        insert::{register_with_buffers, Outcome},
        vacant::Copies,
    },
    volume::SnapshotError,
    RegistrationReply,
};
use std::collections::BTreeMap;

fn main() {
    let mut reward = [0; 192];
    reward[160] = 1;
    reward[168] = 3;
    reward[184] = 1;
    let mut volume = vec![0; 56];
    volume[8..16].copy_from_slice(&1000000u64.to_le_bytes());
    for mask in 0..3 {
        let mut m = BTreeMap::from([(3, volume.clone())]);
        let mut state = [0; 312];
        for (bit, offset, id, stride) in [(1, 248, 16, 104), (2, 280, 24, 48)] {
            state[offset + 8] = 8;
            if mask & bit != 0 {
                state[offset] = 2;
                state[offset + 8] = id;
                m.insert(id as u64, vec![0; 2 * stride]);
            }
        }
        for n in 0..=64u64 {
            let user = [(37 * n % 67) as u8; 20];
            let key = format!("{:02}", 53 * n % 67);
            let copies = Copies {
                key: 1000 + 8 * n,
                value: 2000 + 8 * n,
            };
            let before = (state, m.clone());
            if n == 0 && mask == 0 {
                for ids in [[16, 16], [16, 3], [0, 24], [16, 1000], [2000, 24]] {
                    assert_eq!(
                        register_with_buffers(
                            &mut state,
                            user,
                            &key,
                            Some(&reward),
                            &mut m,
                            copies,
                            ids.map(Some)
                        ),
                        Err(SnapshotError::InvalidLayout)
                    );
                    assert_eq!(before, (state, m.clone()));
                }
                assert_eq!(
                    register_with_buffers(
                        &mut state,
                        user,
                        &key,
                        None,
                        &mut m,
                        copies,
                        [Some(3); 2]
                    ),
                    Ok(Outcome::Reply(RegistrationReply {
                        tag: 15,
                        error: Some(0xa9)
                    }))
                );
                assert_eq!(before, (state, m.clone()));
            }
            let result = register_with_buffers(
                &mut state,
                user,
                &key,
                Some(&reward),
                &mut m,
                copies,
                [Some(16), Some(24)],
            )
            .unwrap();
            if n == 64 {
                assert_eq!(result, Outcome::NeedsGrowthOrTree);
                assert_eq!(before, (state, m.clone()));
                break;
            }
            assert_eq!(
                result,
                Outcome::Reply(RegistrationReply {
                    tag: 14,
                    error: None
                })
            );
            for b in state[248..]
                .iter()
                .chain(&m[&16])
                .chain(&m[&24])
                .chain(&m[&copies.key])
                .chain(&m[&copies.value])
            {
                print!("{b:02x}");
            }
            println!();
        }
    }
}
