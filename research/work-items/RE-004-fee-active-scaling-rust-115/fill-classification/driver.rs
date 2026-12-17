use node115_fee_active_scaling::{
    fill_amount, fill_base, FillClassification, FillFailure, FillLedger, FillProbe,
};
use std::io::{self, BufRead};

struct Ledger {
    cells: [u64; 2],
}
impl FillLedger for Ledger {
    type Stop = ();
    fn fill_word(&mut self, user: &[u8; 20], key: u64) -> Result<&mut u64, ()> {
        let id = user[0];
        print!("L{id},{key} ");
        Ok(&mut self.cells[id as usize - 1])
    }
}
struct Probe([(u64, u64); 2]);
impl FillProbe for Probe {
    fn entry(&mut self, key: u64) -> (u8, u64) {
        print!("P{key} ");
        (self.0[0].0 as u8, self.0[0].1)
    }
    fn linked(&mut self, key: u64) -> (u8, u64) {
        print!("Q{key} ");
        (self.0[1].0 as u8, self.0[1].1)
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut w = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [sel, kind, gross, count, key, tree, len, t, i, linked, u, j, raw, mode, n, dst] =
            std::array::from_fn(|_| w.next().unwrap());
        let mut pair = [[0; 0x128]; 2];
        for (i, row) in pair.iter_mut().enumerate() {
            row[256..276].fill(i as u8 + 1);
            for (off, value) in [
                (56, kind),
                (64, 1),
                (104, 8000),
                (112, n),
                (120, 2),
                (152, gross),
            ] {
                row[off..off + 8].copy_from_slice(&value.to_le_bytes());
            }
        }

        let Some(amount) = fill_amount(fill_base(raw, None), mode as u8, 0.5) else {
            println!("fail");
            continue;
        };
        let credit = amount.credit;
        let keys: &[u64] = if tree == 0 {
            &[]
        } else {
            &[9, 19, 29, 1 << 63, u64::MAX]
        };
        let entries = [[10, 19, 111], [20, 29, 222]];
        let class = FillClassification {
            sorted_keys: keys,
            entries: &entries[..len as usize],
            linked_count: linked,
        };
        let table = [[0; 4], [key, 42, 0, 0]];
        let mut probe = Probe([(t, i), (u, j)]);
        let route = match class.route(&pair, sel as u8, &table[..count as usize], 1, &mut probe) {
            Err(e) => {
                println!("B{},{}", e.index, e.count);
                continue;
            }
            Ok(None) => {
                println!("skip");
                continue;
            }
            Ok(Some(route)) => route,
        };
        let mut ledger = Ledger {
            cells: [u64::MAX - 1, 7],
        };
        let result = route.credit_then_distribute(
            &mut ledger,
            credit,
            |user, old| {
                let id = user[0];
                print!("O{id},{old} ");
                Ok(())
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
