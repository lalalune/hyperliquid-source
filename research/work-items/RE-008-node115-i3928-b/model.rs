#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Write};

type Row = ([u8; 32], [u64; 9]);

fn fixture(index: u8) -> Row {
    let mut key = [0; 32];
    let mut words = [0; 9];
    let byte = |offset: usize| (index as usize * 17 + offset * 13) as u8;
    for (i, b) in key.iter_mut().enumerate() {
        *b = if i == 0 { index } else { byte(i) };
    }
    for (i, w) in words.iter_mut().enumerate() {
        *w = u64::from_le_bytes(std::array::from_fn(|j| byte(32 + 8 * i + j)));
    }
    (key, words)
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let kind = args.next().unwrap();
    let n: u8 = args.next().unwrap().parse().unwrap();
    let epoch: u64 = args.next().unwrap().parse().unwrap();
    let owned: Vec<Row> = match kind.as_str() {
        "ring" => {
            let mut q = VecDeque::with_capacity(n as usize + 3);
            q.resize(n as usize + 2, fixture(255));
            if n > 0 {
                q.push_back(fixture(0));
            }
            q.drain(..n as usize + 2);
            q.extend((1..n).map(fixture));
            let copy = q.clone();
            q.clear();
            copy.into()
        }
        "tree" => {
            let mut map: BTreeMap<_, _> = (0..n).rev().map(fixture).collect();
            let copy = map.clone();
            map.clear();
            copy.into_iter().collect()
        }
        _ => unreachable!(),
    };
    let rejection: u16 = if epoch >= u64::MAX / 20 {
        0x154
    } else if epoch < 7 {
        0x9c
    } else {
        panic!("outside pre-authentication cases")
    };
    let mut out = io::stdout().lock();
    out.write_all(&rejection.to_le_bytes())?;
    for (key, value) in owned {
        out.write_all(&key)?;
        for word in value {
            out.write_all(&word.to_le_bytes())?;
        }
    }
    Ok(())
}
