use node115_fee_active_scaling::{credit_secondary, CreditLedger, CreditWord};
use std::io::{self, BufRead};
struct Cells([u64; 2], u64);
impl CreditLedger for Cells {
    type Stop = u64;
    fn lookup(&mut self, which: CreditWord, user: &[u8; 20], key: u64) -> Result<&mut u64, u64> {
        assert_eq!(*user, std::array::from_fn(|i| i as u8));
        let i = which as usize;
        print!("L{i}/{key}/{} ", self.0[0]);
        if self.1 == 1 + 2 * i as u64 {
            return Err(self.1);
        }
        Ok(&mut self.0[i])
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut w = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [a, b, key, amount, stop] = std::array::from_fn(|_| w.next().unwrap());
        let mut cells = Cells([a, b], stop);
        let result = credit_secondary(
            &mut cells,
            &std::array::from_fn(|i| i as u8),
            key,
            amount,
            |which, old| {
                let i = which as u64;
                print!("H{i}/{old} ");
                if stop == 2 + 2 * i {
                    Err(stop)
                } else {
                    Ok(())
                }
            },
        );
        println!(
            "{} {} {}",
            result.err().unwrap_or_default(),
            cells.0[0],
            cells.0[1]
        );
    }
}
