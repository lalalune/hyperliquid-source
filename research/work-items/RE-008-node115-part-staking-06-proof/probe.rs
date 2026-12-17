#[path = "../../../src/node115-validator-unregister/compact_history.rs"]
mod compact_history;
use compact_history::CompactHistory;
use node115_validator_unregister::*;

fn main() {
    for cap in 0..=17usize {
        let mut slots = vec![[0u8; 80]; cap];
        for (i, row) in slots.iter_mut().enumerate() {
            for (j, byte) in row.iter_mut().enumerate() {
                *byte = ((80 * i + j) * 31 + 7) as u8;
            }
        }
        for head in 0..cap.max(1) {
            for len in 0..=cap {
                let mut header = [0x55; 32];
                header[..8].copy_from_slice(&cap.to_le_bytes());
                header[16..24].copy_from_slice(&head.to_le_bytes());
                header[24..].copy_from_slice(&len.to_le_bytes());
                let history = CompactHistory::from_snapshot(&header, &slots).unwrap();
                let mut state = State::default();
                state.validators.insert(
                    [3; 20],
                    Validator {
                        related_key: [4; 20],
                        payload: vec![],
                    },
                );
                state.history.push(HistoryRow {
                    key: history.last_key(),
                    payload: vec![],
                });
                let status = unregister(&mut state, [3; 20]);
                println!(
                    "{cap} {head} {len} {} {}",
                    status as u16, state.followups[&[4; 20]].history_key
                );
            }
        }
    }
}
