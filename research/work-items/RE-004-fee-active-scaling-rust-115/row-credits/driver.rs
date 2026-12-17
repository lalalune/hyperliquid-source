use node115_fee_active_scaling::{secondary_entry, CreditLedger, CreditWord};
use std::io::{self, BufRead};

fn user(i: usize) -> [u8; 20] {
    std::array::from_fn(|j| (j * 7 + i) as u8)
}
struct Cells([[u64; 2]; 3]);
impl CreditLedger for Cells {
    type Stop = &'static str;
    fn lookup(
        &mut self,
        which: CreditWord,
        u: &[u8; 20],
        key: u64,
    ) -> Result<&mut u64, Self::Stop> {
        let i = u[19] as usize - 133;
        assert_eq!(*u, user(i));
        assert_eq!(key, u64::MAX - 1);
        let j = which as usize;
        print!("L{i}{j} ");
        Ok(&mut self.0[i][j])
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut w = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [value, start, seed, stop] = std::array::from_fn(|_| w.next().unwrap());
        let rows: Vec<_> = w.collect();
        let mut raw = [0; 120];
        for (at, x) in [(48, start), (56, rows.len() as u64), (64, value)] {
            raw[at..at + 8].copy_from_slice(&x.to_le_bytes());
        }
        raw[72..92].copy_from_slice(&user(2));
        let mut cells = Cells([[seed, seed / 2]; 3]);
        let result = match secondary_entry(&raw) {
            Err(_) => "scale",
            Ok(None) => "skip",
            Ok(Some(entry)) => entry
                .distribute(
                    u64::MAX - 1,
                    &mut cells,
                    |addr| {
                        print!("R{addr} ");
                        let index = addr.wrapping_sub(start) / 32;
                        if stop == 1 && index == 1 {
                            return Err("read");
                        }
                        let mut row = [0; 28];
                        row[..8].copy_from_slice(&rows[index as usize].to_le_bytes());
                        row[8..].copy_from_slice(&user(index as usize % 3));
                        Ok(row)
                    },
                    |which, old| {
                        let j = which as u64;
                        print!("H{j}/{old} ");
                        if stop == j + 2 {
                            Err("hook")
                        } else {
                            Ok(())
                        }
                    },
                )
                .err()
                .unwrap_or("ok"),
        };
        print!("{result}");
        for v in cells.0.into_iter().flatten() {
            print!(" {v}")
        }
        println!();
    }
}
