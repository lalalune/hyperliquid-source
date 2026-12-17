use node115_bridge_request_abi::*;
use std::io::{self, Read, Write};
#[path="../../../../src/node115-nested-certificate-decision/src/keccak.rs"]
#[rustfmt::skip]
mod keccak;

fn main() -> io::Result<()> {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data)?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    assert_eq!(data.len() % 167, 0);
    for row in data.chunks_exact(167) {
        let input: &[u8; 128] = row[..128].try_into().unwrap();
        let case = row[129];
        let key = u128::from_le_bytes(row[131..147].try_into().unwrap());
        let contract: [u8; 20] = row[147..].try_into().unwrap();
        let registry = [(row[130], [(key, contract)].into())].into();
        let mut tracker = WithdrawalTracker::default();
        let pair = WithdrawalKeys::from_caller(input)
            .ok()
            .filter(|_| case != 6);
        if let Some(k) = pair {
            let g = tracker.0.entry(k.outer).or_default();
            g.pairs
                .insert(k.nested, WithdrawalStore::Ring(Default::default()));
            if case == 11 {
                let mut other = k.nested;
                other.word ^= 1;
                g.selection = Some(other);
            }
        }
        let mut roster = WithdrawalRoster::default();
        let epoch = (1u64 << 63) + 17;
        let validators = roster
            .0
            .entry(if case == 1 { 17 } else { epoch })
            .or_default();
        let (a, b, c) = match case {
            7 => (1, 1, 1),
            8 => (1, u64::MAX, 1),
            9 => (0, u64::MAX, 1),
            10 => (0, 0, 0),
            _ => (1, 2, 1),
        };
        let mut address = [3; 20];
        if case == 2 {
            address[19] ^= 1;
        }
        validators.insert(
            [0x85; 32],
            (
                address,
                WithdrawalStakes::Ring([([1; 20], b), ([2; 20], c)].into()),
            ),
        );
        validators.insert(
            [0x35; 32],
            (
                if case == 2 || case == 5 {
                    [4; 20]
                } else {
                    address
                },
                WithdrawalStakes::Tree([([0; 20], a)].into()),
            ),
        );
        let mut output = [0xa5; 112];
        let mut digest = [0; 32];
        let mut calls = 0;
        let result = tracker.process_roster_withdrawal(
            input,
            &[3; 20],
            row[128],
            &registry,
            |x| {
                calls += 1;
                keccak::keccak256(x)
            },
            |aux, d| {
                assert_eq!(aux, &input[16..88]);
                digest = *d;
                let mut reply = [3; 21];
                reply[0] = 0;
                if case == 3 {
                    reply[0] = 1;
                    reply[8..16].copy_from_slice(&d[..8]);
                }
                if case == 4 {
                    reply[20] ^= 1;
                }
                reply
            },
            (&roster, epoch),
            std::array::from_fn(|i| i as u8 ^ 0x9d),
            &mut output,
        );
        let status = match result {
            None => 0,
            Some(SelectionUpdate::Selected) => 1,
            Some(SelectionUpdate::Updated) => 2,
            Some(SelectionUpdate::Conflict) => 3,
            _ => panic!(),
        };
        let mut stored = [0; 104];
        if let Some(k) = pair {
            let g = &tracker.0[&k.outer];
            assert_eq!(g.selection == Some(k.nested), status == 1);
            assert_eq!(g.selection.is_some(), status == 1 || case == 11);
            let WithdrawalStore::Ring(rows) = &g.pairs[&k.nested] else {
                panic!()
            };
            assert_eq!(rows.len(), usize::from(matches!(status, 1 | 2)));
            if let Some((id, aux)) = rows.front() {
                stored[..32].copy_from_slice(id);
                for (chunk, x) in stored[32..].chunks_exact_mut(8).zip(aux) {
                    chunk.copy_from_slice(&x.to_le_bytes());
                }
            }
        } else {
            assert!(tracker.0.is_empty());
        }
        out.write_all(&[status, calls])?;
        out.write_all(&digest)?;
        out.write_all(&output)?;
        out.write_all(&stored)?;
    }
    out.flush()
}
