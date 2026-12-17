use selection::{select, View};
use std::io::{stdin, BufRead};
fn main() {
    for l in stdin().lock().lines() {
        let v: Vec<i128> = l
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let mut mark = [0; 96];
        mark[32..40].copy_from_slice(&(v[1] as u64).to_le_bytes());
        let p = select(View::Direct(&[mark]), 0, v[0] as i64, v[3] as u32).unwrap();
        match numeric::numeric(
            &p,
            v[2] as u64,
            v[4] as u32,
            v[5] as i64,
            [v[6] as i64, v[7] as i64, v[8] as i64],
            v[9] as u8,
        ) {
            Err(e) => println!("{e:?}"),
            Ok(n) => {
                let mut words = vec![
                    n.entry_price.map(f64::to_bits),
                    Some(n.tag as u64),
                    Some(n.divisor as u64),
                ];
                words.extend(n.values.map(|x| Some(x.to_bits())));
                println!("{words:?}");
            }
        }
    }
}
