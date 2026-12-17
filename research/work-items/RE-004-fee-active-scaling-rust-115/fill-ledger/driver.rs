use node115_fee_active_scaling::{fill_route, FillFailure, FillLedger};
use std::io::{self, BufRead};

struct Ledger {
    cells: [u64; 2],
    stop: u64,
}
impl FillLedger for Ledger {
    type Stop = ();
    fn fill_word(&mut self, user: &[u8; 20], key: u64) -> Result<&mut u64, ()> {
        let id = user[0];
        print!("L{id},{key} ");
        if self.stop == id as u64 {
            return Err(());
        }
        Ok(&mut self.cells[id as usize - 1])
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut w = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [sel, flag, gross, same, a, b, credit, stop, n, dst] =
            std::array::from_fn(|_| w.next().unwrap());
        let mut pair = [[0; 0x128]; 2];
        for (i, row) in pair.iter_mut().enumerate() {
            row[256..276].fill(if same != 0 { 1 } else { i as u8 + 1 });
            for (off, value) in [
                (56, 1u64),
                (64, 1),
                (104, 8000),
                (112, n),
                (120, 2),
                (152, gross),
            ] {
                row[off..off + 8].copy_from_slice(&value.to_le_bytes());
            }
        }
        let route = fill_route(&pair, sel as u8, flag as u8, &[[0; 4], [0, 42, 0, 0]], 1)
            .unwrap()
            .unwrap();
        let mut ledger = Ledger {
            cells: [a, b],
            stop,
        };
        let result = route.credit_then_distribute(
            &mut ledger,
            credit,
            |user, old| {
                let id = user[0];
                print!("O{id},{old} ");
                if stop == id as u64 + 2 {
                    Err(())
                } else {
                    Ok(())
                }
            },
            |size| {
                print!("A{size} ");
                dst
            },
            |d, s, n| print!("C{d},{s},{n} "),
        );
        match result {
            Ok(Some(d)) => print!("D{}", d.gross),
            Ok(None) => panic!(),
            Err(FillFailure::Ledger(())) => print!("stop"),
            Err(FillFailure::Clone(e)) => print!("E{},{}", e.alignment, e.bytes),
        }
        println!(" {:?}", ledger.cells);
    }
}
