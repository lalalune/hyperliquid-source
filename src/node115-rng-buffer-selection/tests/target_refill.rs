//! The composed fallback against target-derived refill vectors for node #115 (SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Rows come from `research/work-items/RE-001-node115-rng-refill-emulation`, which interprets
//! all five dispatch arms of the refill entry `0x5bba800` and finds identical results. The draw
//! window passes object+0x120 as the 48-byte state and object+0x10 as the output, so the
//! composed `complete_four_block_fallback` must install exactly these words and state bytes.

use node115_rng_buffer_selection::{State, Step, begin};

const VECTORS: &str = include_str!("../../node115-rng-refill/tests/target_emulation.tsv");

fn words<const N: usize>(hex: &str) -> [u32; N] {
    std::array::from_fn(|i| u32::from_str_radix(&hex[8 * i..8 * i + 8], 16).unwrap())
}

fn le_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

#[test]
fn composed_fallback_matches_every_emulated_refill_row() {
    let mut count = 0;
    for row in VECTORS.lines().filter(|line| !line.starts_with('#')) {
        let row: Vec<&str> = row.split('\t').collect();
        let (key, tail) = (words::<8>(row[1]), words::<4>(row[2]));
        let (out, after) = (words::<64>(row[3]), words::<4>(row[4]));
        let mut key_state = [0u8; 48];
        key_state[..32].copy_from_slice(&le_bytes(&key));
        key_state[32..].copy_from_slice(&le_bytes(&tail));
        let mut state = State {
            cursor: 64,
            remaining: 4096,
            base_budget: 65536,
            observed_epoch: 3,
            key_state,
            buffer: [0; 64],
        };
        let word = match begin(&mut state, 3) {
            Step::Refill(request) => request.complete_four_block_fallback(),
            _ => panic!("{}: fixture did not select the fast refill", row[0]),
        };
        assert_eq!(word, out[0], "{}", row[0]);
        assert_eq!(state.buffer, out, "{}", row[0]);
        assert_eq!(&state.key_state[..32], &le_bytes(&key)[..], "{}", row[0]);
        assert_eq!(&state.key_state[32..], &le_bytes(&after)[..], "{}", row[0]);
        assert_eq!(
            (state.cursor, state.remaining),
            (1, 4096 - 256),
            "{}",
            row[0]
        );
        count += 1;
    }
    assert_eq!(count, 24);
}
