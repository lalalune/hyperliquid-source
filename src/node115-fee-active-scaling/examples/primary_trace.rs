// Offline differential driver. Input contains only stimuli and a stop event.
use node115_fee_active_scaling::{fill_distribution, FillCall, PrimaryLedger};
use std::cell::RefCell;
use std::io::{self, BufRead};

struct Events {
    stop: usize,
    trace: RefCell<Vec<String>>,
}

impl Events {
    fn push(&self, name: String) -> Result<(), ()> {
        let mut trace = self.trace.borrow_mut();
        trace.push(name);
        if trace.len() == self.stop {
            return Err(());
        }
        Ok(())
    }
}

struct Ledger<'a> {
    cells: [[u64; 6]; 2],
    events: &'a Events,
}

impl PrimaryLedger for Ledger<'_> {
    type Stop = ();
    fn primary_cell(
        &mut self,
        context: u64,
        user: &[u8; 20],
        key: u64,
    ) -> Result<&mut [u64; 6], ()> {
        assert_eq!((context, key), (0x1234, u64::MAX - 3));
        let index = usize::from(user[19]);
        assert_eq!(&user[..19], &[0xab; 19]);
        self.events.push(format!("L{index}"))?;
        Ok(&mut self.cells[index])
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let values: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let [kind, amount, gross, rebate, protocol, credit, paid, net, pool, other, destination, stop]: [u64; 12] =
            values.try_into().unwrap();
        let events = Events {
            stop: stop as usize,
            trace: RefCell::default(),
        };
        let mut ledger = Ledger {
            cells: [
                [11, credit, 13, paid, net, pool],
                [21, other, 23, 24, 25, 26],
            ],
            events: &events,
        };
        let mut side = [0; 0xb0];
        for (offset, value) in [
            (0x38, kind),
            (0x40, amount),
            (0x60, 1 << 63),
            (0x98, gross),
            (0xa0, rebate),
            (0xa8, protocol),
        ] {
            side[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        let mut user = [0xab; 20];
        user[19] = 0;
        side[0x48..0x5c].copy_from_slice(&user);
        side[0x5b] = destination as u8;
        let distribution = fill_distribution(&side, |_| unreachable!(), |_, _, _| unreachable!())
            .unwrap()
            .unwrap();
        let call = FillCall {
            context: 0x1234,
            user: &user,
            key: u64::MAX - 3,
            distribution,
        };
        let result = call.apply_primary(&mut ledger, |d| events.push(format!("{d:?}")));
        print!("{} {}", events.trace.borrow().join(","), result.is_ok());
        for word in ledger.cells.iter().flatten() {
            print!(" {word}");
        }
        println!();
    }
}
