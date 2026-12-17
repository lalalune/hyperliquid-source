use node115_bridge_request_abi::{
    prepare_withdrawal, SelectionUpdate::*, WithdrawalStore::*, WithdrawalWeights,
};
use std::io::{Read, Write};

fn main() {
    let mut bytes = vec![];
    std::io::stdin().read_to_end(&mut bytes).unwrap();
    let mut out = std::io::stdout().lock();
    for case in bytes.chunks_exact(28) {
        let [mode, mask, id, n] = case[..4].try_into().unwrap();
        let weights: WithdrawalWeights = case[4..]
            .chunks_exact(8)
            .enumerate()
            .map(|(i, x)| ([i as u8; 32], u64::from_le_bytes(x.try_into().unwrap())))
            .collect();
        let active = (mode & 1 == 0).then_some(&weights);
        let rows = (0..4)
            .filter(|k| mask & (1 << k) != 0)
            .chain(4..4 + n)
            .map(|k| ([k; 32], [u64::MAX; 9]));
        let mut store = if mode & 2 == 0 {
            Ring(rows.collect())
        } else {
            Tree(rows.collect())
        };
        let mut output = [0xac; 112];
        let input = [3; 128];
        let mut reply = [id; 112];
        reply[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
        let args = prepare_withdrawal(&input, &[0; 20], &[0; 21], || reply, |_| true, &mut output)
            .unwrap();
        let mut choice = (mode & 4 != 0).then_some(args.keys.nested);
        let before = store.has_withdrawal_quorum(&weights);
        let status = args
            .apply_active_snapshot(&mut choice, &mut store, active, &mut output)
            .unwrap();
        let after = store.has_withdrawal_quorum(&weights);
        let (len, row) = match &store {
            Ring(r) => (r.len(), r.iter().find(|x| x.0 == [id; 32]).map(|x| &x.1)),
            Tree(t) => (t.len(), t.get(&[id; 32])),
        };
        assert_eq!(&output[..2], &[0xa2, 1]);
        assert_eq!(&output[2..], &[0xac; 110]);
        out.write_all(&[
            before as u8,
            after as u8,
            match status {
                SignerMissing => 0,
                Updated => 1,
                Selected => 2,
                Conflict => panic!(),
            },
            choice.is_some() as u8,
            len as u8,
            row.map_or(0, |v| v[0] as u8),
        ])
        .unwrap();
    }
}
