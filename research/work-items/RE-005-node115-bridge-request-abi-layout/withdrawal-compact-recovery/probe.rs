use node115_bridge_request_abi::*;
use std::io::{self, Read, Write};
#[path="../../../../src/node115-nested-certificate-decision/src/keccak.rs"]
#[rustfmt::skip]
mod keccak;
fn main() -> io::Result<()> {
    let mut data = vec![];
    io::stdin().read_to_end(&mut data)?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    assert_eq!(data.len() % 167, 0);
    for row in data.chunks_exact(167) {
        let x = &row[..128].try_into().unwrap();
        let addr = &row[128..148].try_into().unwrap();
        let key = u128::from_le_bytes(row[148..164].try_into().unwrap());
        let mode = row[164];
        let fail = row[165] != 0;
        let registry = [(row[166], [(key, [9; 20])].into())].into();
        let mut tracker = WithdrawalTracker::default();
        let keys = WithdrawalKeys::from_caller(x).ok();
        if let Some(k) = keys {
            tracker
                .0
                .entry(k.outer)
                .or_default()
                .pairs
                .insert(k.nested, WithdrawalStore::Ring(Default::default()));
        }
        let mut roster = WithdrawalRoster::default();
        roster.0.entry(17).or_default().insert(
            [7; 32],
            (*addr, WithdrawalStakes::Tree([([1; 20], 9)].into())),
        );
        let mut output = [0xa5; 112];
        let mut trace = [0xff; 97];
        let status = tracker.process_signed_withdrawal(
            x,
            addr,
            mode,
            &registry,
            keccak::keccak256,
            |rs, id, d| {
                trace[0] = id;
                trace[1..65].copy_from_slice(rs);
                trace[65..].copy_from_slice(d);
                (!fail).then(|| std::array::from_fn(|i| i as u8))
            },
            |kind| 0xfedcba9876543200 | kind as u64,
            (&roster, 17),
            [0; 112],
            &mut output,
        );
        let mut stored = [0; 72];
        if let Some(k) = keys {
            let g = &tracker.0[&k.outer];
            let WithdrawalStore::Ring(rows) = &g.pairs[&k.nested] else {
                panic!()
            };
            assert_eq!(g.selection.is_some(), status.is_some());
            assert_eq!(rows.len(), usize::from(status.is_some()));
            if let Some((id, words)) = rows.front() {
                assert_eq!(*id, [7; 32]);
                for (dst, w) in stored.chunks_exact_mut(8).zip(words) {
                    dst.copy_from_slice(&w.to_le_bytes());
                }
            }
        }
        assert!(matches!(status, None | Some(SelectionUpdate::Selected)));
        out.write_all(&trace)?;
        out.write_all(&output)?;
        out.write_all(&stored)?;
    }
    Ok(())
}
