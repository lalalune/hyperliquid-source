// MIT. Record offsets below are relative to the iterator item, before tagging.
use std::io::{self, Read, Write};

const SYSTEM: [u8; 20] = [0x22; 20];

struct Call {
    sender: [u8; 20],
    target: [u8; 20],
    value: [u8; 32],
    gas: u64,
    kind: u8,
    data: Vec<u8>,
}

fn project(item: &[u8]) -> Call {
    let address = |i| item[i..i + 20].try_into().unwrap();
    let amount: [u8; 32] = item[..32].try_into().unwrap();
    match item.len() {
        56 => Call {
            sender: SYSTEM,
            target: address(32),
            value: amount,
            gas: 30_000,
            kind: 0,
            data: Vec::new(),
        },
        192 if item[40..48] == [0; 8] => {
            let mut data = vec![0xa9, 0x05, 0x9c, 0xbb];
            data.resize(16, 0);
            data.extend_from_slice(&item[168..188]);
            data.extend(amount.iter().rev());
            Call {
                sender: address(128),
                target: address(148),
                value: [0; 32],
                gas: 200_000,
                kind: 1,
                data,
            }
        }
        _ => panic!("outside fixed layouts"),
    }
}

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let mut out = io::stdout().lock();
    // Test protocol: length, stack argument, previous context byte, item.
    let mut rows = input.as_slice();
    while !rows.is_empty() {
        let n = rows[0] as usize;
        let call = project(&rows[3..3 + n]);
        let before_loop = if rows[1] != 0 || call.sender == SYSTEM {
            1
        } else {
            rows[2]
        };
        out.write_all(&call.gas.to_le_bytes()).unwrap();
        out.write_all(&call.value).unwrap();
        out.write_all(&call.sender).unwrap();
        out.write_all(&call.target).unwrap();
        out.write_all(&[call.kind, before_loop, 0]).unwrap();
        out.write_all(&call.data).unwrap();
        rows = &rows[3 + n..];
    }
}
