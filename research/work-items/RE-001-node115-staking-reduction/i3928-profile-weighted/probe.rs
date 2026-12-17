use node115_staking_projection::profiles::{
    submit::Cleanup,
    vote::{
        store::{
            acquire::*,
            quorum::{pair_quorum, weighted::ring_quorum},
        },
        *,
    },
};
use node115_staking_weight_comparison::exceeds_threshold;
use node115_validator_epoch_ring::{Admission, EpochLookup, lookup_epoch};
use std::{
    cell::RefCell,
    io::{self, Read},
};
thread_local! {static HISTORY:RefCell<Vec<u8>>=const{RefCell::new(Vec::new())};}
const BASE: u64 = 0x600000000;
fn view(data: &[u8], addr: u64) -> Option<&[u8]> {
    data.get(addr.checked_sub(BASE)? as usize..)
}
fn lookup(data: &[u8], epoch: u64) -> EpochLookup<'_> {
    lookup_epoch(data[256..288].try_into().unwrap(), epoch, |p| view(data, p)).unwrap()
}
#[derive(Default)]
struct Pair(Vec<[u8; 32]>);
impl Votes for Pair {
    fn quorum(&mut self, e: u64) -> bool {
        HISTORY.with_borrow(|data| {
            let EpochLookup::Selected { members, .. } = lookup(data, e) else {
                panic!()
            };
            let records = [[4, 1, 0, self.0.len() as u64], [0, 1, 0, 0]];
            let result = pair_quorum(&records, e, |_, s| {
                ring_quorum(
                    members,
                    s,
                    |p| {
                        if p == 1 {
                            Some(self.0.as_flattened())
                        } else {
                            view(data, p)
                        }
                    },
                    exceeds_threshold,
                )
                .unwrap()
            })
            .unwrap();
            print!("Q{e}/{}", result as u8);
            result
        })
    }
    fn insert(&mut self, k: &[u8; 32]) {
        if let Err(i) = self.0.binary_search(k) {
            self.0.insert(i, *k)
        }
        print!("I");
        for b in k {
            print!("{b:02x}")
        }
    }
    fn records(&self) -> Records {
        [[0; 4]; 2]
    }
    fn clone_sequence(&mut self, b: bool) -> [u64; 4] {
        print!("S{}", b as u8);
        [if b { 0 } else { 4 }, 123, 4, 5]
    }
    fn clone_tree(&mut self, _: bool, _: u64, _: u64) -> [u64; 3] {
        unreachable!()
    }
}
fn main() {
    let mut buf = [0; 8299];
    let mut input = io::stdin().lock();
    while input.read_exact(&mut buf).is_ok() {
        let (d, a) = buf.split_at(107);
        HISTORY.with_borrow_mut(|v| *v = a.to_vec());
        let head = a[784] as usize;
        let keys = (0..a[792] as usize)
            .map(|i| {
                let at = 3200 + 32 * ((head + i) % 4);
                a[at..at + 32].try_into().unwrap()
            })
            .collect();
        let mut store = Epochs::Ring(
            [(
                91,
                Epoch {
                    pending: d[0] != 0,
                    pair: Some(Pair(keys)),
                },
            )]
            .into(),
        );
        let result = store
            .submit(
                91,
                77,
                d[74..].try_into().unwrap(),
                |e, k| lookup(a, e).admit(k, |p| view(a, p)).unwrap() == Admission::Member,
                |p, k| p.0.contains(k),
                |event| match event {
                    Cleanup::Buffer { address, bytes } => print!("B{address}/{bytes}"),
                    _ => unreachable!(),
                },
            )
            .unwrap();
        let Epochs::Ring(rows) = store else { panic!() };
        let row = &rows[0].1;
        print!("={}/{result}:1/", row.pending as u8);
        for k in &row.pair.as_ref().unwrap().0 {
            print!("{:02x}", k[31])
        }
        println!();
    }
}
