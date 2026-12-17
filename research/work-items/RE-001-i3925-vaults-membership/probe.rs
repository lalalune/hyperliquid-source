//! Compare ordered probes separately from the logical ledger result.
use node115_vault_weight_update::{BaseLedger, Movement};
use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::io::{self, BufRead};

thread_local! {
    static TRACE: RefCell<Vec<[u8;20]>> = const { RefCell::new(Vec::new()) };
}

#[derive(Eq, PartialEq)]
struct Key([u8; 20]);
impl Ord for Key {
    fn cmp(&self, rhs: &Self) -> Ordering {
        TRACE.with(|trace| trace.borrow_mut().push(rhs.0));
        self.0.cmp(&rhs.0)
    }
}
impl PartialOrd for Key {
    fn partial_cmp(&self, rhs: &Self) -> Option<Ordering> {
        Some(self.cmp(rhs))
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<i64>().unwrap());
        let [n, byte, value, credit, start, delta] =
            std::array::from_fn(|_| fields.next().unwrap());
        let key = |x| {
            let mut k = [0x55; 20];
            k[byte as usize] = x;
            k
        };
        let mut ledger = BaseLedger::default();
        let mut traced = BTreeSet::new();
        for i in 1..=n {
            let k = key((i * 12) as u8);
            ledger.members.insert(k);
            traced.insert(Key(k));
        }
        let selected = key(value as u8);
        TRACE.with(|trace| trace.borrow_mut().clear());
        let inserted = traced.insert(Key(selected));
        ledger.rows.entry(selected).or_default().start = start;
        let movement = if credit != 0 {
            Movement::Credit
        } else {
            Movement::Debit
        };
        let mut reports = 0;
        ledger.apply(movement(selected, delta as u64), || reports += 1);
        assert!(ledger.members.iter().eq(traced.iter().map(|k| &k.0)));
        print!(
            "{} {} {}",
            ledger.rows[&selected].start,
            reports,
            u8::from(inserted)
        );
        TRACE.with(|trace| {
            for k in trace.borrow().iter() {
                print!(" {}", k[byte as usize]);
            }
        });
        println!();
    }
}
