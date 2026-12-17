use referral::{
    index::{
        insert::{
            threshold::{register_with_trees, TreeStorage},
            Outcome,
        },
        lookup_code, lookup_referrer,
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
    for rank in 0..65usize {
        let head = rank % 64;
        let mut m = BTreeMap::from([(3, volume.clone())]);
        let mut state = [0; 312];
        state[256] = 8;
        state[288] = 8;
        for n in 0..64usize {
            let i = (n * 37 + head) % 64;
            let k = 2 * i as u8 + 1;
            let ptr = 1000 + i as u64 * 8;
            let reply = referral::index::insert::register_with_buffers(
                &mut state,
                [k; 20],
                &char::from(k).to_string(),
                Some(&reward),
                &mut m,
                Copies {
                    key: ptr,
                    value: ptr + 4,
                },
                [Some(16), Some(24)],
            )
            .unwrap();
            assert_eq!(
                reply,
                Outcome::Reply(RegistrationReply {
                    tag: 14,
                    error: None
                })
            );
        }
        let user = [(2 * rank) as u8; 20];
        let code_rank = (rank * 37 + 13) % 65;
        let key = if code_rank == 0 {
            String::new()
        } else {
            format!("{}x", char::from((code_rank * 2 - 1) as u8))
        };
        let a = [30, 31, 32, 33, 34, 35, 36];
        let plan = TreeStorage {
            address: a,
            code: [40, 41, 42, 43, 44, 45, 46],
            split: [(rank < 48).then_some(37), (code_rank < 48).then_some(47)],
            copies: Copies {
                key: 5000,
                value: 5100,
            },
        };
        let before = (state, m.clone());
        let mut bad = plan;
        bad.code[6] = 31;
        assert_eq!(
            register_with_trees(&mut state, user, &key, Some(&reward), &mut m, bad),
            Err(SnapshotError::InvalidLayout)
        );
        if rank < 48 || code_rank < 48 {
            let mut bad = plan;
            bad.split = [None; 2];
            assert_eq!(
                register_with_trees(&mut state, user, &key, Some(&reward), &mut m, bad),
                Ok(Outcome::NeedsGrowthOrTree)
            );
        }
        assert_eq!((state, m.clone()), before);
        let reply =
            register_with_trees(&mut state, user, &key, Some(&reward), &mut m, plan).unwrap();
        assert_eq!(
            reply,
            Outcome::Reply(RegistrationReply {
                tag: 14,
                error: None
            })
        );
        assert!(!m.contains_key(&16) && !m.contains_key(&24));
        let v = m.iter().map(|(&k, v)| (k, v.as_slice())).collect();
        for i in 0..64u8 {
            let k = 2 * i + 1;
            assert!(
                lookup_referrer(&state[248..], &v, &[k; 20])
                    .unwrap()
                    .occupied
            );
            assert!(
                lookup_code(&state[280..], &v, &char::from(k).to_string())
                    .unwrap()
                    .occupied
            );
        }
        assert!(lookup_referrer(&state[248..], &v, &user).unwrap().occupied);
        assert!(lookup_code(&state[280..], &v, &key).unwrap().occupied);
        for (u, c, e) in [(user, "", 0xa8), ([255; 20], key.as_str(), 0xa7)] {
            assert_eq!(
                referral::index::registration_reply(&state, &u, c, Some(&reward), &v).unwrap(),
                RegistrationReply {
                    tag: 15,
                    error: Some(e)
                }
            );
        }
        for b in &state[248..] {
            print!("{b:02x}");
        }
        for id in (30..38).chain(40..48).chain([5000, 5100]) {
            if let Some(data) = m.get(&id) {
                for b in data {
                    print!("{b:02x}");
                }
            }
        }
        println!();
    }
}
