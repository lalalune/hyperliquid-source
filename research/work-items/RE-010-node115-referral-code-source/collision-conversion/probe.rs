use referral::{
    index::{
        insert::{threshold::register_at_capacity, Outcome},
        lookup_referrer,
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
    for head in 0..64usize {
        let mut m = BTreeMap::from([
            (3, volume.clone()),
            (16, vec![0; 6656]),
            (24, vec![0; 3072]),
        ]);
        let mut state = [0; 312];
        for (offset, id) in [(248, 16), (280, 24)] {
            state[offset] = 64;
            state[offset + 8] = id;
            state[offset + 16] = head as u8;
            state[offset + 24] = 64;
        }
        for i in 0..64usize {
            let k = 2 * i as u8 + 1;
            let ptr = 1000 + i as u64 * 8;
            m.insert(ptr, vec![k]);
            m.insert(ptr + 4, vec![k]);
            let rows = referral::index::vacant::rows(
                [k; 20],
                std::str::from_utf8(&[k]).unwrap(),
                i as u64,
                Copies {
                    key: ptr,
                    value: ptr + 4,
                },
            )
            .unwrap();
            let j = (i + head) % 64;
            m.get_mut(&16).unwrap()[104 * j..104 * j + 104].copy_from_slice(&rows.referrer);
            m.get_mut(&24).unwrap()[48 * j..48 * j + 48].copy_from_slice(&rows.code);
        }

        let before = (state, m.clone());
        let user = [2 * head as u8; 20];

        let ids = [30, 31, 32, 33, 34, 35, 36];
        for bad in [0, 16, 24, 31, 1000] {
            let mut invalid = ids;
            invalid[0] = bad;
            assert_eq!(
                register_at_capacity(&mut state, user, "A", Some(&reward), &mut m, invalid),
                Err(SnapshotError::InvalidLayout)
            );
        }
        for (u, r, error) in [([1; 20], Some(&reward[..]), 0xa8), (user, None, 0xa9)] {
            assert_eq!(
                register_at_capacity(&mut state, u, "A", r, &mut m, [0; 7]),
                Ok(Outcome::Reply(RegistrationReply {
                    tag: 15,
                    error: Some(error)
                }))
            );
        }
        assert_eq!((state, m.clone()), before);
        let reply =
            register_at_capacity(&mut state, user, "A", Some(&reward), &mut m, ids).unwrap();
        assert_eq!(
            reply,
            Outcome::Reply(RegistrationReply {
                tag: 15,
                error: Some(0xa7)
            })
        );
        assert_eq!(state[255], 128, "tree tag after collision");
        assert!(!m.contains_key(&16));
        for id in [16, 30, 31, 32, 33, 34, 35, 36] {
            assert!(!before.1.contains_key(&id) || id == 16);
        }
        for (&id, data) in &before.1 {
            if id != 16 {
                assert_eq!(m.get(&id), Some(data));
            }
        }
        assert_eq!(m.len(), before.1.len() + 6);
        assert_eq!(state[280..], before.0[280..]);
        let view = m.iter().map(|(&k, v)| (k, v.as_slice())).collect();
        for i in 0..=128u8 {
            assert_eq!(
                lookup_referrer(&state[248..], &view, &[i; 20])
                    .unwrap()
                    .occupied,
                i % 2 == 1
            );
        }
        for b in &state[248..280] {
            print!("{b:02x}");
        }
        for id in 30..37 {
            for b in &m[&id] {
                print!("{b:02x}");
            }
        }
        println!();
    }
}
