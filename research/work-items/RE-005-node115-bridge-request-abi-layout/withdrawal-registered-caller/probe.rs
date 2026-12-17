use node115_bridge_request_abi::*;
use std::io::{self, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
#[path="../../../../src/node115-nested-certificate-decision/src/keccak.rs"]
#[rustfmt::skip]
mod keccak;

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut w = io::BufWriter::new(io::stdout().lock());
    std::panic::set_hook(Box::new(|_| {}));
    assert_eq!(data.len() % 167, 0);
    for row in data.chunks_exact(167) {
        let input: &[u8; 128] = row[..128].try_into().unwrap();
        let mode = row[128];
        let case = row[129];
        let key = u128::from_le_bytes(row[131..147].try_into().unwrap());
        let contract: [u8; 20] = row[147..].try_into().unwrap();
        let registry = [(row[130], [(key, contract)].into())].into();
        let mut tracker = WithdrawalTracker::default();
        let keys = WithdrawalKeys::from_caller(input).ok();
        if let Some(k) = keys {
            if case != 6 {
                tracker
                    .0
                    .entry(k.outer)
                    .or_default()
                    .pairs
                    .insert(k.nested, WithdrawalStore::Ring(Default::default()));
            }
        }
        let mut history = WithdrawalHistory::new();
        history
            .entry(11)
            .or_default()
            .insert([0x85; 32], WithdrawalStakes::Tree([([0; 20], 2)].into()));
        let mut output = [0xa5; 112];
        let mut hashes = Vec::new();
        let mut recovery = None;
        let mut second = false;
        let result = catch_unwind(AssertUnwindSafe(|| {
            tracker.process_registered_withdrawal(
                input,
                &[3; 20],
                mode,
                &registry,
                |b| {
                    let h = keccak::keccak256(b);
                    hashes.push(h);
                    h
                },
                |aux, digest| {
                    assert_eq!(aux, &input[16..88]);
                    recovery = Some(*digest);
                    let mut reply = [3; 21];
                    reply[0] = 0;
                    if case == 3 {
                        reply[0] = 1;
                        reply[8..16].copy_from_slice(&digest[..8]);
                    }
                    if case == 4 {
                        reply[20] ^= 1;
                    }
                    reply
                },
                || {
                    second = true;
                    let mut r = [0x85; 112];
                    r[..2].copy_from_slice(
                        &(if case == 5 { 0x2a2u16 } else { 0x1a2u16 }).to_le_bytes(),
                    );
                    r
                },
                (&history, if case == 7 { 12 } else { 11 }),
                &mut output,
            )
        }));
        let tag = match result {
            Err(e) => {
                assert_eq!(
                    e.downcast_ref::<String>()
                        .map(String::as_str)
                        .or_else(|| e.downcast_ref::<&str>().copied()),
                    Some("called `Option::unwrap()` on a `None` value")
                );
                1
            }
            Ok(None) => 0,
            Ok(Some(TrackResult::Pair(SelectionUpdate::SignerMissing))) => 2,
            Ok(Some(TrackResult::Pair(SelectionUpdate::Selected))) => 3,
            _ => panic!(),
        };
        w.write_all(&[
            tag,
            hashes.len() as u8,
            recovery.is_some() as u8,
            second as u8,
        ])
        .unwrap();
        w.write_all(hashes.first().unwrap_or(&[0; 32])).unwrap();
        w.write_all(&recovery.unwrap_or_default()).unwrap();
        w.write_all(&output).unwrap();
        let mut stored = [0; 104];
        if let Some(k) = keys.filter(|_| case != 6) {
            let group = &tracker.0[&k.outer];
            assert_eq!(group.selection, (tag == 3).then_some(k.nested));
            let WithdrawalStore::Ring(rows) = &group.pairs[&k.nested] else {
                panic!()
            };
            assert_eq!(rows.len(), usize::from(tag == 3));
            if let Some((id, aux)) = rows.front() {
                stored[..32].copy_from_slice(id);
                for (chunk, x) in stored[32..].chunks_exact_mut(8).zip(aux) {
                    chunk.copy_from_slice(&x.to_le_bytes());
                }
            }
        } else {
            assert!(tracker.0.is_empty());
        }
        w.write_all(&stored).unwrap();
    }
}
