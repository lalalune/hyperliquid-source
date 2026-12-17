use node115_bridge_request_abi::*;
use std::collections::VecDeque;
use std::io::{self, Write};

fn key(x: usize) -> NativeWithdrawalKey {
    let mut address = [0; 20];
    address[19] = (x / 6) as u8;
    NativeWithdrawalKey {
        word: (x % 6) as u64,
        address,
    }
}
fn ring<const N: usize>(n: usize, head: usize) -> VecDeque<(NativeWithdrawalKey, [u64; N])> {
    let mut rows = VecDeque::with_capacity(11);
    for i in 0..11 {
        rows.push_back((key(0), [0; N]));
    }
    for _ in 0..head {
        rows.pop_front();
        rows.push_back((key(0), [0; N]));
    }
    rows.truncate(n);
    for (i, row) in rows.iter_mut().enumerate() {
        *row = (key(i * 2 + 1), [i as u64; N]);
    }
    rows
}
fn encode(r: Result<usize, usize>) -> u8 {
    match r {
        Ok(i) => i as u8,
        Err(i) => 128 + i as u8,
    }
}
fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut h = WithdrawalHistory::new();
    h.entry(3)
        .or_default()
        .insert([5; 32], WithdrawalStakes::Ring([([1; 20], 1)].into()));
    for n in 0..=11 {
        for head in 0..11 {
            let outer = ring::<9>(n, head);
            let nested = ring::<8>(n, 10 - head);
            for x in 0..=2 * n + 1 {
                for y in 0..=2 * n + 1 {
                    let a = key(x);
                    let b = key(y);
                    let mut input = [0x33; 128];
                    input[..8].copy_from_slice(&b.word.to_le_bytes());
                    input[8..16].copy_from_slice(&a.word.to_le_bytes());
                    input[88..108].copy_from_slice(&a.address);
                    input[108..].copy_from_slice(&b.address);
                    let mut result = [0x77; 112];
                    let mut resolved = 255;
                    let mut found = 255;
                    let req = prepare_withdrawal(
                        &input,
                        &[0; 20],
                        &[0; 21],
                        || {
                            let mut second = [5; 112];
                            second[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
                            second
                        },
                        |keys| {
                            let pos = keys.ring_positions(&outer, |i| {
                                resolved = i as u8;
                                &nested
                            });
                            if let Some((_, j)) = pos {
                                found = j as u8;
                            }
                            pos.is_some()
                        },
                        &mut result,
                    );
                    let mut selection = None;
                    if let Some(r) = req {
                        let mut store = WithdrawalStore::Ring(Default::default());
                        assert_eq!(
                            r.apply_withdrawal_history(
                                &mut selection,
                                &mut store,
                                &h,
                                3,
                                &mut result
                            ),
                            Some(SelectionUpdate::Selected)
                        );
                        assert_eq!(selection, Some(r.keys.nested));
                        assert_eq!(
                            store,
                            WithdrawalStore::Ring([([5; 32], [0x3333333333333333; 9])].into())
                        );
                    }
                    out.write_all(&[
                        encode(outer_position(&outer, &a)),
                        encode(nested_position(&nested, &b)),
                        resolved,
                        found,
                        selection.is_some() as u8,
                    ])
                    .unwrap();
                    out.write_all(&result).unwrap();
                }
            }
        }
    }
}
