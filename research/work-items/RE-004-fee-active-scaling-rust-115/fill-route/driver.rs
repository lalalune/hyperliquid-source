use node115_fee_active_scaling::fill_route;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut w = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [sel, flag, index, count] = std::array::from_fn(|_| w.next().unwrap());
        let mut pair = [[0; 0x128]; 2];
        for (i, row) in pair.iter_mut().enumerate() {
            row[0x100..0x114].fill(i as u8 + 1);
        }
        for off in [56, 64, 96, 120, 152] {
            pair[usize::from(sel != 0)][off..off + 8]
                .copy_from_slice(&w.next().unwrap().to_le_bytes());
        }
        let table = [[9, 41, 7, 1], [8, 42, 6, 2]];
        match fill_route(
            &pair,
            sel as u8,
            flag as u8,
            &table[..count as usize],
            index,
        ) {
            Ok(None) => println!("skip"),
            Err(e) => println!("B{} {}", e.index, e.count),
            Ok(Some(route)) => {
                print!("{}", route.key);
                for user in [route.peer, route.current].into_iter().flatten() {
                    print!(" {}", user[0]);
                    assert!(user.iter().all(|&b| b == user[0]));
                }
                println!();
            }
        }
    }
}
