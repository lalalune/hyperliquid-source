//! Owned value projection of node115 fresh single-write hash; not original Rust ABI.
fn round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13);
    v[1] ^= v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16);
    v[3] ^= v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21);
    v[3] ^= v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17);
    v[1] ^= v[2];
    v[2] = v[2].rotate_left(32);
}
fn initial(k0: u64, k1: u64) -> [u64; 4] {
    [
        0x736f6d6570736575 ^ k0,
        0x646f72616e646f6d ^ k1,
        0x6c7967656e657261 ^ k0,
        0x7465646279746573 ^ k1,
    ]
}

fn absorb(mut v: [u64; 4], word: u64) -> [u64; 4] {
    v[3] ^= word;
    round(&mut v);
    v[0] ^= word;
    v
}

pub fn fresh_hash(k0: u64, k1: u64, word: u64) -> u64 {
    fresh_hash_bytes(k0, k1, &word.to_le_bytes())
}

/// One raw byte write into fresh state, without a slice length prefix.
/// The #115 fixed-width callers supply 8, 16 or 20 bytes.
pub fn fresh_hash_bytes(k0: u64, k1: u64, bytes: &[u8]) -> u64 {
    let mut v = initial(k0, k1);
    let (blocks, tail) = bytes.as_chunks::<8>();
    for block in blocks {
        v = absorb(v, u64::from_le_bytes(*block));
    }
    // The writer leaves up to seven bytes below the low length byte.
    let mut last = [0; 8];
    last[..tail.len()].copy_from_slice(tail);
    last[7] = bytes.len() as u8;
    finish(v, u64::from_le_bytes(last))
}

fn finish(mut v: [u64; 4], tag: u64) -> u64 {
    v[3] ^= tag;
    round(&mut v);
    v[0] ^= tag;
    v[2] ^= 0xff;
    for _ in 0..3 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}
#[cfg(test)]
mod tests {
    #[test]
    fn fixed_width_and_length_rollover() {
        // RAX observations in RE-001-node115-part-foundation-21-proof/offline.log.
        let input: Vec<_> = (0..257).map(|j| (j * 197 + 14) as u8).collect();
        for (n, expected) in [
            (16, 0xafb0bab76c0d7d1f),
            (20, 0x945f6e801a784e2a),
            (255, 0xbc47cb928759e623),
            (256, 0xdd84a755ad491d7b),
            (257, 0x06a3ceffcf7de020),
        ] {
            assert_eq!(super::fresh_hash_bytes(1, 2, &input[..n]), expected);
        }
    }

    #[test]
    fn word_path_matches_frozen_implementation() {
        let rows =
            include_str!("../../research/work-items/RE-014-u64-key-hash-115/target-smoke.tsv");
        for row in rows.lines() {
            let mut values = row.split('\t').map(|x| x.parse::<u64>().unwrap());
            let a = values.next().unwrap();
            let b = values.next().unwrap();
            let word = values.next().unwrap();
            let expected = values.next().unwrap();
            assert_eq!(super::original::fresh_hash(a, b, word), expected);
            assert_eq!(super::fresh_hash(a, b, word), expected);
        }
    }
}

// RE-014 pins this source and its original smoke vectors by digest.
#[cfg(test)]
#[path = "lib.rs"]
mod original;
