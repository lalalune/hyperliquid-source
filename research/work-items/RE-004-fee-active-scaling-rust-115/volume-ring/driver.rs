use node115_fee_active_scaling::*;
use std::collections::VecDeque;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|s| s.parse::<usize>().unwrap());
        let [cap, head, len, key] = std::array::from_fn(|_| it.next().unwrap());
        let mut rows = VecDeque::with_capacity(cap);
        for _ in 0..cap {
            rows.push_back(VolumeRow {
                key: 0,
                words: [0; 2],
            });
        }
        rows.rotate_left(head);
        rows.truncate(len);
        for (i, row) in rows.iter_mut().enumerate() {
            row.key = it.next().unwrap() as i32;
            row.words = [i as u64 + 1, 1000 + i as u64];
        }
        let found = volume_search(&rows, &(key as i32));
        print!("{found:?} ");
        if let Some(pair) = compact_volume(&mut rows, key as u32) {
            pair[1] += 7;
        }
        print!("{}", rows.as_slices().0.len());
        for row in rows {
            print!(" {} {} {}", row.key, row.words[0], row.words[1]);
        }
        println!();
    }
}
