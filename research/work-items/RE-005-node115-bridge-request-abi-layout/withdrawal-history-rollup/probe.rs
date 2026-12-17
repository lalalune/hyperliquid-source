use node115_bridge_request_abi::{
    prepare_withdrawal, SelectionUpdate::*, WithdrawalHistory, WithdrawalStakes::*, WithdrawalStore,
};
use std::{
    collections::VecDeque,
    io::{Read, Write},
};
fn main() {
    let mut cases = vec![];
    std::io::stdin().read_to_end(&mut cases).unwrap();
    let mut out = std::io::stdout().lock();
    for bytes in cases.chunks_exact(36) {
        let [mode, n, shift, id] = bytes[..4].try_into().unwrap();
        let w: Vec<_> = bytes[4..]
            .chunks_exact(8)
            .map(|x| u64::from_le_bytes(x.try_into().unwrap()))
            .collect();
        let rows = (0..n).map(|k| ([k; 20], w[(k % 3) as usize]));
        let stakes = if mode & 1 == 0 {
            let mut r = VecDeque::with_capacity(n as usize);
            for _ in 0..shift {
                r.push_back(([0; 20], 0));
            }
            r.extend(rows.clone().take((n - shift) as usize));
            r.drain(..shift as usize);
            r.extend(rows.skip((n - shift) as usize));
            if shift > 0 {
                assert!(!r.as_slices().1.is_empty())
            }
            Ring(r)
        } else {
            Tree(rows.collect())
        };
        out.write_all(&stakes.weight().to_le_bytes()).unwrap();
        let mut history = WithdrawalHistory::new();
        history.insert(0, Default::default());
        history.insert(
            u64::MAX,
            [([0; 32], stakes), ([1; 32], Tree([([1; 20], w[3])].into()))].into(),
        );
        let mut reply = [id; 112];
        reply[..2].copy_from_slice(&[0xa2, 1]);
        let mut output = [0xaa; 112];
        let request = prepare_withdrawal(
            &[4; 128],
            &[0; 20],
            &[0; 21],
            || reply,
            |_| true,
            &mut output,
        )
        .unwrap();
        let mut selection = None;
        let mut store = WithdrawalStore::Ring(Default::default());
        let epoch = match mode >> 1 {
            0 => u64::MAX,
            1 => 0,
            _ => u64::MAX - 1,
        };
        let result = request
            .apply_withdrawal_history(&mut selection, &mut store, &history, epoch, &mut output)
            .unwrap();
        assert_eq!(&output[..2], &[0xa2, 1]);
        let WithdrawalStore::Ring(rows) = store else {
            panic!()
        };
        out.write_all(&[
            match result {
                SignerMissing => 0,
                Updated => 1,
                Selected => 2,
                Conflict => panic!(),
            },
            selection.is_some() as u8,
            rows.len() as u8,
        ])
        .unwrap();
    }
}
