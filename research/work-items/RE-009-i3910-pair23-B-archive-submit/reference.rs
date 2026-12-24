//! Independent projection of archive keys, index values and separate writes.
//! The final payload is an explicit fixture for the opaque block encoder.
use std::io::{self, BufRead};

fn uint(value: u64, out: &mut Vec<u8>) {
    let width = match value {
        0..=127 => {
            out.push(value as u8);
            return;
        }
        128..=255 => 1,
        256..=65535 => 2,
        65536..=0xffff_ffff => 4,
        _ => 8,
    };
    out.push(match width {
        1 => 0xcc,
        2 => 0xcd,
        4 => 0xce,
        _ => 0xcf,
    });
    out.extend_from_slice(&value.to_be_bytes()[8 - width..]);
}

fn archive(
    height: u64,
    block_hash: &[u8; 32],
    txs: &[[u8; 32]],
    payload: &[u8],
    mut write: impl FnMut(Vec<u8>, Vec<u8>) -> Result<(), ()>,
) {
    let mut number = Vec::new();
    uint(height, &mut number);
    let _ = write([&b"En"[..], block_hash].concat(), number.clone());
    for (index, hash) in txs.iter().enumerate() {
        let mut pair = vec![0x92];
        pair.extend_from_slice(&number);
        uint(index as u64, &mut pair);
        let _ = write([&b"Et"[..], hash].concat(), pair);
    }
    let _ = write(
        [&b"Eb"[..], &height.to_be_bytes()].concat(),
        payload.to_vec(),
    );
}

fn main() {
    for line in io::stdin().lock().lines() {
        let query = line.unwrap();
        let mut words = query.split_whitespace();
        let height = words.next().unwrap().parse::<u64>().unwrap();
        let n = words.next().unwrap().parse::<u16>().unwrap();
        let fail: Vec<_> = words.map(|w| w.parse::<usize>().unwrap()).collect();
        let txs: Vec<[u8; 32]> = (0..n)
            .map(|i| {
                let mut h = std::array::from_fn(|j| j.saturating_sub(2) as u8);
                h[..2].copy_from_slice(&i.to_be_bytes());
                h
            })
            .collect();
        let mut position = 0;
        archive(
            height,
            &std::array::from_fn(|j| j as u8),
            &txs,
            b"fixture",
            |key, value| {
                position += 1;
                for b in key {
                    print!("{b:02x}");
                }
                print!(" ");
                for b in value {
                    print!("{b:02x}");
                }
                println!();
                if fail.contains(&position) {
                    Err(())
                } else {
                    Ok(())
                }
            },
        );
        println!();
    }
}
