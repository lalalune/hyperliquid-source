use std::cell::RefCell;
use std::io::{self, BufRead};
use weights::amount::{lookup_amount, AmountContext, AmountOverflow, AmountStore};
use weights::{AmountOwner, WeightChange};

struct Inputs {
    events: RefCell<String>,
    bits: u32,
    cell: i64,
    fallback: i64,
    held: AmountStore<3>,
    other: AmountStore<3>,
    third: AmountStore<4>,
    tag: u8,
    extra: u64,
}

impl Inputs {
    fn event(&self, ch: char) {
        self.events.borrow_mut().push(ch);
    }
    fn key(&self, key: &[u8; 20], ch: char) {
        assert_eq!(*key, std::array::from_fn(|i| i as u8));
        self.event(ch);
    }
}

impl AmountContext for Inputs {
    type Cell = i64;
    fn cell(&self, key: &[u8; 20]) -> Option<&i64> {
        self.key(key, 'A');
        (self.bits & 1 != 0).then_some(&self.cell)
    }
    fn default_cell(&self) -> &i64 {
        if self.bits & 2 != 0 {
            self.event('I');
        }
        &self.fallback
    }
    fn convert_base(&self, cell: &i64) -> i64 {
        self.event(if std::ptr::eq(cell, &self.cell) {
            'C'
        } else {
            'D'
        });
        *cell
    }
    fn balances(&self, key: &[u8; 20]) -> Option<&AmountStore<3>> {
        self.key(key, 'B');
        (self.bits & 4 != 0).then_some(&self.held)
    }
    fn default_balances(&self) -> &AmountStore<3> {
        if self.bits & 8 != 0 {
            self.event('J');
        }
        &self.other
    }
    fn third(&self, key: &[u8; 20]) -> &AmountStore<4> {
        self.key(key, 'M');
        &self.third
    }
    fn convert_extra(&self, store: &AmountStore<4>) -> (u8, u64) {
        assert!(std::ptr::eq(store, &self.third));
        self.event('E');
        (self.tag, self.extra)
    }
    fn report(&self, site: AmountOverflow) {
        self.event(match site {
            AmountOverflow::UnsignedSum => 'U',
            AmountOverflow::SignedTotal => 'S',
        });
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace().map(|s| s.parse::<i128>().unwrap());
        let bits = f.next().unwrap() as u32;
        let ctx = Inputs {
            bits,
            events: RefCell::default(),
            cell: f.next().unwrap() as i64,
            fallback: f.next().unwrap() as i64,
            held: AmountStore::Ring([(0, [f.next().unwrap() as u64, 0, 0])].into()),
            other: AmountStore::Tree([(0, [f.next().unwrap() as u64, 0, 0])].into()),
            third: AmountStore::Tree([(((bits & 16) == 0) as u64, [0; 4])].into()),
            tag: f.next().unwrap() as u8,
            extra: f.next().unwrap() as u64,
        };
        let mut result = None;
        let owner = AmountOwner {
            key: std::array::from_fn(|i| i as u8),
            mode: 0,
            children: None,
        };
        let _change = WeightChange::prepare_with_lookups(
            0,
            1,
            owner,
            |key| {
                let value = lookup_amount(&ctx, key);
                result = Some(value);
                value
            },
            |_| panic!(),
        );
        println!("{} {}", result.unwrap(), ctx.events.into_inner());
    }
}
