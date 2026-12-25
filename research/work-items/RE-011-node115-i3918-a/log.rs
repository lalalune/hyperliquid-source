use evm::{
    journal::{Journal, Log},
    Address, EvmStateAdapter, U256,
};
use std::io::{self, BufRead};

struct Frame {
    stack: Vec<U256>,
    gas: u64,
    words: u64,
    cost: u64,
    base: usize,
    memory: Vec<u8>,
    address: Address,
    read_only: bool,
}
struct Rates {
    byte: u64,
    topic: u64,
    linear: u64,
    divisor: u64,
}

fn narrow(x: U256) -> Result<u64, u8> {
    if x.0[1..] == [0; 3] {
        Ok(x.0[0])
    } else {
        Err(0x24)
    }
}

impl Frame {
    fn emit(
        &mut self,
        n: usize,
        rates: Rates,
        journal: &mut Journal<EvmStateAdapter>,
    ) -> Result<(), u8> {
        assert!(matches!(n, 3 | 4));
        if self.read_only {
            return Err(0x28);
        }
        if self.stack.len() < 2 {
            return Err(0x2c);
        }
        let offset = self.stack.pop().unwrap();
        let length = narrow(self.stack.pop().unwrap())?;
        // Separate checked topic product from the two saturating operations.
        let topics = rates
            .topic
            .checked_mul(n as u64)
            .expect("topic charge overflow");
        let fee = length.saturating_mul(rates.byte).saturating_add(topics);
        self.gas = self.gas.checked_sub(fee).ok_or(0x20u8)?;
        let data = if length == 0 {
            Vec::new()
        } else {
            let start = narrow(offset)?;
            let words = start.saturating_add(length).div_ceil(32);
            if words > self.words {
                let total = words
                    .saturating_mul(rates.linear)
                    .saturating_add(words.saturating_mul(words) / rates.divisor);
                let delta = total.wrapping_sub(self.cost);
                // Both counters persist even if the second gas debit fails.
                self.words = words;
                self.cost = total;
                self.gas = self.gas.checked_sub(delta).ok_or(0x21u8)?;
                let end = self
                    .base
                    .checked_add((words as usize).checked_mul(32).unwrap())
                    .unwrap();
                self.memory.resize(end, 0);
            }
            let lo = self.base.checked_add(start as usize).unwrap();
            self.memory[lo..lo.checked_add(length as usize).unwrap()].to_vec()
        };
        if self.stack.len() < n {
            return Err(0x2c);
        }
        let topics = self
            .stack
            .drain(self.stack.len() - n..)
            .rev()
            .map(|v| v.to_be_bytes())
            .collect();
        journal.log(Log {
            address: self.address,
            topics,
            data,
        });
        Ok(())
    }
}

fn bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn main() {
    let db = EvmStateAdapter::new();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut number = || fields.next().unwrap().parse::<u64>().unwrap();
        let n = number() as usize;
        let rates = Rates {
            byte: number(),
            topic: number(),
            linear: number(),
            divisor: number(),
        };
        let mut f = Frame {
            gas: number(),
            words: number(),
            cost: number(),
            base: number() as usize,
            read_only: number() != 0,
            address: bytes(fields.next().unwrap()).try_into().unwrap(),
            memory: bytes(&fields.next().unwrap()[1..]),
            stack: fields
                .map(|x| U256::from_be_bytes(bytes(x).try_into().unwrap()))
                .collect(),
        };
        let mut j = Journal::new(&db);
        let status = f.emit(n, rates, &mut j).err().unwrap_or(0);
        let (_, logs) = j.finish();
        print!(
            "{} {} {} {} {} {} {} ",
            status,
            f.gas,
            f.stack.len(),
            f.words,
            f.cost,
            f.memory.len(),
            logs.len()
        );
        if let [log] = logs.as_slice() {
            for byte in log
                .address
                .iter()
                .chain(log.topics.iter().flatten())
                .chain(&log.data)
            {
                print!("{byte:02x}")
            }
            let mut rollback = Journal::new(&db);
            let mark = rollback.checkpoint();
            rollback.log(log.clone());
            rollback.revert(mark);
            assert!(rollback.finish().1.is_empty());
        }
        println!();
    }
}
