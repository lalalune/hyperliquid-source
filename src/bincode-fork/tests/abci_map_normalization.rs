use bincode_fork::{DecodeError, abci::GreetingHash, decode_from_slice, encode_to_vec, standard};

fn fixture(keys: &[u8]) -> Vec<u8> {
    let mut wire = vec![1];
    wire.extend([0xaa; 32]);
    for side in [0, 100] {
        wire.push(keys.len() as u8);
        for (i, &key) in keys.iter().enumerate() {
            wire.extend([7; 19]);
            wire.push(key);
            wire.extend([side + i as u8; 8]);
            wire.push(255 - i as u8);
        }
    }
    wire.extend([0xbb; 32]);
    wire
}

#[test]
fn both_maps_keep_the_last_complete_signature() {
    for n in [0, 1, 2, 19, 20, 21, 64, 65, 66] {
        let mut keys: Vec<u8> = (0..n).rev().collect();
        if n >= 2 {
            keys[0] = 0;
        }
        let wire = fixture(&keys);
        let (mut hash, used) = decode_from_slice::<GreetingHash>(&wire, standard()).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(encode_to_vec(&hash, standard()).unwrap(), wire);
        hash.normalize_maps();
        let GreetingHash::Maps {
            left,
            right,
            first,
            last,
        } = &hash
        else {
            panic!()
        };
        assert_eq!((*first, *last), ([0xaa; 32], [0xbb; 32]));
        for (side, rows) in [(0, left), (100, right)] {
            assert_eq!(rows.len(), usize::from(n - u8::from(n >= 2)));
            for (k, (key, signature)) in rows.iter().enumerate() {
                let winner = n - 1 - k as u8;
                assert_eq!(key[19], k as u8);
                assert_eq!(signature.limbs, [u64::from(side + winner); 8]);
                assert_eq!(signature.recovery, 255 - winner);
            }
        }
    }
}

#[test]
fn repeated_runs_and_bad_late_duplicate() {
    let mut wire = fixture(&[2, 1, 2, 1, 2]);
    let (mut hash, _) = decode_from_slice::<GreetingHash>(&wire, standard()).unwrap();
    hash.normalize_maps();
    let GreetingHash::Maps { left, right, .. } = hash else {
        panic!()
    };
    for (side, rows) in [(0, left), (100, right)] {
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].1.limbs, [side + 3; 8]);
        assert_eq!(rows[1].1.limbs, [side + 4; 8]);
    }
    // Corrupt the last right row's first limb. Duplicate keys still require a full read.
    let limb = wire.len() - 32 - 9;
    wire[limb] = 255;
    assert!(matches!(
        decode_from_slice::<GreetingHash>(&wire, standard()),
        Err(DecodeError::InvalidIntegerType { .. })
    ));
}
