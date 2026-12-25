// SPDX-License-Identifier: MIT
// The same map source used for the object builds, with the system test allocator.
#[path = "split.rs"]
mod split;
use split::L1Map;
use std::collections::VecDeque;
use std::io::{self, BufRead, Write};

type History = L1Map<u64, [u8; 32]>;

fn snapshot(map: &History, output: &mut impl Write) -> io::Result<()> {
    let L1Map::Small(rows) = map else {
        panic!("ring unexpectedly promoted")
    };
    let (a, b) = rows.as_slices();
    for word in [rows.capacity(), a.len(), b.len()] {
        output.write_all(&word.to_le_bytes())?;
    }
    for (key, data) in rows {
        output.write_all(&key.to_le_bytes())?;
        output.write_all(data)?;
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line?;
        let mut words = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let capacity = words.next().unwrap() as usize;
        let rotation = words.next().unwrap() as usize;
        let watermark = words.next().unwrap();
        let mut ring = VecDeque::with_capacity(capacity);
        for _ in 0..rotation {
            ring.push_back((0, [0; 32]));
            ring.pop_front().unwrap();
        }
        for (i, key) in words.enumerate() {
            let data = std::array::from_fn(|j| (37 * i + 3 * j) as u8);
            ring.push_back((key, data));
        }
        let mut map = History::Small(ring);
        snapshot(&map, &mut out)?;
        let keep = map.split_off(&watermark.saturating_add(1));
        snapshot(&map, &mut out)?;
        snapshot(&keep, &mut out)?;
    }
    out.flush()
}
