use node115_bridge_request_abi::*;
use std::io::{self, Write};

fn main() {
    let mut writer = io::BufWriter::new(io::stdout().lock());
    for case in 0..12 {
        for bit in 0..=1024 {
            let mut input: [u8; 128] = std::array::from_fn(|i| i as u8);
            if bit < 1024 {
                input[bit / 8] ^= 1 << (bit % 8);
            }
            if case == 0 {
                input[..8].copy_from_slice(&0x0ccc_cccc_cccc_ccccu64.to_le_bytes());
            }
            let key = |i: usize, j: usize| WithdrawalKey {
                address: input[i..i + 20].try_into().unwrap(),
                word: u64::from_le_bytes(input[j..j + 8].try_into().unwrap()),
            };
            let outer = key(88, 8);
            let nested = key(108, 0);
            let mut tracker = WithdrawalTracker::default();
            let mut selected = nested;
            if case == 7 {
                selected.address[19] ^= 1;
            }
            let mut group = WithdrawalGroup::default();
            if matches!(case, 7 | 10) {
                group.selection = Some(selected);
            }
            if case != 5 {
                group
                    .pairs
                    .insert(nested, WithdrawalStore::Ring(Default::default()));
            }
            if case != 4 {
                tracker.0.insert(outer, group);
            }
            let mut history = WithdrawalHistory::new();
            let signer = [0x85; 32];
            let entry = history.entry(11).or_default();
            let stakes = |w| WithdrawalStakes::Tree([([0; 20], w)].into());
            entry.insert(signer, stakes(2));
            entry.insert([0; 32], stakes(if case == 8 { 1 } else { 0 }));
            let mut called = false;
            let mut encoded = [0; 224];
            let mut output = [0xa5; 112];
            let mut first_called = false;
            let mut result = tracker.process_withdrawal(
                &input,
                &[3; 20],
                |abi| {
                    first_called = true;
                    encoded = *abi;
                    let mut r = [3; 21];
                    if case == 1 {
                        r[0] = 1;
                        r[8..16].fill(0xab);
                    }
                    if case == 2 {
                        r[20] ^= 1;
                    }
                    r
                },
                || {
                    called = true;
                    let mut r = [0x85; 112];
                    r[..2].copy_from_slice(
                        &(if case == 3 { 0x2a2u16 } else { 0x1a2u16 }).to_le_bytes(),
                    );
                    r
                },
                (&history, if case == 6 { 12 } else { 11 }),
                &mut output,
            );
            if case == 11 && result.is_some() {
                assert_eq!(result, Some(TrackResult::Pair(SelectionUpdate::Selected)));
                input[16..88].fill(0xfe);
                result = tracker.process_withdrawal(
                    &input,
                    &[3; 20],
                    |_| [3; 21],
                    || {
                        let mut r = [0x85; 112];
                        r[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
                        r
                    },
                    (&history, 11),
                    &mut output,
                );
            }
            let tag = match result {
                None => 0,
                Some(TrackResult::Pair(SelectionUpdate::SignerMissing)) => 1,
                Some(TrackResult::Pair(SelectionUpdate::Conflict)) => 2,
                Some(TrackResult::Pair(SelectionUpdate::Updated)) => 3,
                Some(TrackResult::Pair(SelectionUpdate::Selected)) => 4,
                _ => panic!(),
            };
            writer
                .write_all(&[first_called as u8, called as u8, tag, tracker.0.len() as u8])
                .unwrap();
            writer.write_all(&encoded).unwrap();
            writer.write_all(&output).unwrap();
            let g = tracker.0.get(&outer);
            writer
                .write_all(&[g.map_or(0, |group| group.pairs.len()) as u8])
                .unwrap();
            writer
                .write_all(
                    &g.and_then(|group| group.selection)
                        .map_or([0; 28], |k| k.native_prefix()),
                )
                .unwrap();
            let mut row = [0; 104];
            if let Some(store) = g.and_then(|group| group.pairs.get(&nested)) {
                let WithdrawalStore::Ring(rows) = store else {
                    panic!()
                };
                assert!(rows.len() <= 1);
                if let Some((s, aux)) = rows.front() {
                    row[..32].copy_from_slice(s);
                    for (i, w) in aux.iter().enumerate() {
                        row[32 + i * 8..40 + i * 8].copy_from_slice(&w.to_le_bytes());
                    }
                }
            }
            writer.write_all(&row).unwrap();
        }
    }
}
