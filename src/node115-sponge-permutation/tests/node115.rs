use node115_sponge_permutation::permute;

fn lanes(line: &str) -> [u64; 25] {
    assert_eq!(line.len(), 400);
    std::array::from_fn(|i| {
        u64::from_str_radix(&line[i * 16..i * 16 + 16], 16)
            .unwrap()
            .swap_bytes()
    })
}

// All 200 bytes of every pre-Rust row from the 0x5cda380 permutation.
#[test]
fn full_state_matches_frozen_node115_vectors() {
    let inputs =
        include_str!("../../../research/work-items/RE-009-sponge-permutation-115/inputs.txt");
    let expected =
        include_str!("../../../research/work-items/RE-009-sponge-permutation-115/expected.txt");
    assert_eq!(
        (inputs.lines().count(), expected.lines().count()),
        (262, 262)
    );
    for (i, (input, output)) in inputs.lines().zip(expected.lines()).enumerate() {
        let mut state = lanes(input);
        permute(&mut state);
        assert_eq!(state, lanes(output), "fixture {i}");
    }
}

use node115_sponge_permutation::{absorb136, Cursor::*};

#[test]
fn update_at_every_split_and_after_squeeze() {
    let input =
        include_str!("../../../research/work-items/RE-009-sponge-permutation-115/inputs.txt");
    let gold =
        include_str!("../../../research/work-items/RE-009-sponge-permutation-115/expected.txt");
    let mask: [u8; 136] = std::array::from_fn(|i| (i * 73 % 255 + 1) as u8);
    for (before, after) in input.lines().zip(gold.lines()) {
        let before = lanes(before);
        let after = lanes(after);
        // Cancel a nonzero mask to land exactly on a sealed native input.
        let mut start = before;
        for (lane, bytes) in start.iter_mut().zip(mask.chunks_exact(8)) {
            *lane ^= u64::from_le_bytes(bytes.try_into().unwrap());
        }
        for split in 0..136 {
            let mut state = start;
            assert_eq!(
                absorb136(&mut state, Absorbing(0), &mask[..split]),
                Some(split)
            );
            let partial: Vec<_> = state.into_iter().flat_map(u64::to_le_bytes).collect();
            let original: Vec<_> = before.into_iter().flat_map(u64::to_le_bytes).collect();
            for i in 0..200 {
                let remaining = if (split..136).contains(&i) {
                    mask[i]
                } else {
                    0
                };
                assert_eq!(partial[i], original[i] ^ remaining);
            }
            assert_eq!(
                absorb136(&mut state, Absorbing(split), &mask[split..]),
                Some(0)
            );
            assert_eq!(state, after);
        }
        for cursor in [Squeezing, Absorbing(136)] {
            let mut state = before;
            assert_eq!(absorb136(&mut state, cursor, &[]), Some(0));
            assert_eq!(state, after);
        }
        let mut state = before;
        assert_eq!(absorb136(&mut state, Squeezing, &[0xab]), Some(1));
        state[0] ^= 0xab;
        assert_eq!(state, after);
    }
}

#[test]
fn reject_invalid_offset_before_writing() {
    for offset in [137, usize::MAX] {
        let mut state = [42; 25];
        assert_eq!(absorb136(&mut state, Absorbing(offset), &[1]), None);
        assert_eq!(state, [42; 25]);
    }
}

#[test]
fn two_blocks_and_a_tail_in_one_call() {
    let bytes: [u8; 273] = std::array::from_fn(|i| i.wrapping_mul(19) as u8);
    let mut state = [0; 25];
    let mut expected = state;
    for block in bytes[..272].chunks_exact(136) {
        for (lane, chunk) in expected.iter_mut().zip(block.chunks_exact(8)) {
            *lane ^= u64::from_le_bytes(chunk.try_into().unwrap());
        }
        permute(&mut expected);
    }
    expected[0] ^= u64::from(bytes[272]);
    assert_eq!(absorb136(&mut state, Absorbing(0), &bytes), Some(1));
    assert_eq!(state, expected);
}
