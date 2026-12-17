use node115_bridge_request_abi::*;
use node115_nested_certificate_decision::{keccak::keccak256, recover::Secp256k1};
use std::{
    cell::RefCell,
    io::{self, Read, Write},
};
fn main() -> io::Result<()> {
    let curve = node115_consensus::signing::verification_primitives().curve;
    let mut stdin = vec![];
    io::stdin().read_to_end(&mut stdin)?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    assert_eq!(stdin.len() % 208, 0);
    let mut tracker = WithdrawalTracker::default();
    for row in stdin.chunks_exact(208) {
        let mode = row[0];
        let name = u128::from_le_bytes(row[1..17].try_into().unwrap());
        let registry = [(5 - mode, [(name, row[17..37].try_into().unwrap())].into())].into();
        let addrs: [[u8; 20]; 2] = [
            row[37..57].try_into().unwrap(),
            row[57..77].try_into().unwrap(),
        ];
        let mut roster = WithdrawalRoster::default();
        for (i, a) in addrs.iter().enumerate() {
            roster.0.entry(1).or_default().insert(
                [i as u8; 32],
                (*a, WithdrawalStakes::Tree([([0; 20], 2 - i as u64)].into())),
            );
        }
        let x = row[80..].try_into().unwrap();
        let keys = WithdrawalKeys::from_caller(x).unwrap();
        if row[77] == 0 {
            tracker = WithdrawalTracker::default();
            tracker
                .0
                .entry(keys.outer)
                .or_default()
                .pairs
                .insert(keys.nested, WithdrawalStore::Ring(Default::default()));
        }
        let updates = RefCell::new(Vec::new());
        let mut reply = [165; 112];
        let status = tracker.process_signed_withdrawal(
            x,
            &addrs[row[78] as usize],
            mode,
            &registry,
            |b| {
                let mut v = updates.borrow_mut();
                v.extend_from_slice(&(b.len() as u16).to_le_bytes());
                v.extend_from_slice(b);
                keccak256(b)
            },
            |rs, id, d| {
                curve.recover(
                    rs[..32].try_into().unwrap(),
                    rs[32..].try_into().unwrap(),
                    id,
                    d,
                )
            },
            |kind| 0xd500 + kind as u64,
            (&roster, 1),
            [0; 112],
            &mut reply,
        );
        out.write_all(&updates.into_inner())?;
        let group = tracker.0.values().next().unwrap();
        let WithdrawalStore::Ring(rows) = group.pairs.values().next().unwrap() else {
            panic!()
        };
        let tag = match status {
            None => 0,
            Some(SelectionUpdate::Updated) => 1,
            Some(SelectionUpdate::Selected) => 2,
            _ => panic!(),
        };
        out.write_all(&[tag, group.selection.is_some() as u8, rows.len() as u8])?;
        out.write_all(&reply)?;
        for (id, words) in rows {
            out.write_all(id)?;
            for w in words {
                out.write_all(&w.to_le_bytes())?;
            }
        }
    }
    Ok(())
}
