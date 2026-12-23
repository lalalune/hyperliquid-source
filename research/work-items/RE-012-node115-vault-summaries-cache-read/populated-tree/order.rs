// SPDX-License-Identifier: MIT
use std::{
    collections::BTreeMap,
    env,
    io::{self, Write},
};

fn main() {
    let mut out = io::stdout().lock();
    for arg in env::args().skip(1) {
        let n = arg.parse::<u64>().unwrap();
        let mut rows = BTreeMap::new();
        for i in (0..n).rev() {
            let mut key = [0u8; 20];
            key[12..].copy_from_slice(&i.to_be_bytes());
            rows.insert(key, (i * 37 + 9).to_le_bytes());
        }
        for (key, value) in rows {
            out.write_all(&key).unwrap();
            out.write_all(&value).unwrap();
        }
    }
}
