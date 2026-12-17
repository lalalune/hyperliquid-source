use node115_staking_projection::profiles::{
    submit::Cleanup,
    vote::{store::acquire::*, *},
};
use node115_validator_epoch_ring::{Admission::*, lookup_epoch};
use std::{
    cell::Cell,
    io::{self, Read},
};
thread_local! {static Q:Cell<u8>=const{Cell::new(0)};}
#[derive(Default)]
struct Pair(Vec<[u8; 32]>);
impl Votes for Pair {
    fn quorum(&mut self, e: u64) -> bool {
        print!("Q{e}");
        let q = Q.get();
        Q.set(q >> 1);
        q & 1 != 0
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
    let mut data = [0; 8299];
    let mut input = io::stdin().lock();
    while input.read_exact(&mut data).is_ok() {
        let (data, a) = data.split_at(107);
        Q.set(data[1]);
        let view = |addr: u64| a.get(addr.checked_sub(0x600000000)? as usize..);
        let read = |i: usize| u64::from_le_bytes(a[i..i + 8].try_into().unwrap());
        let mut rows = std::collections::VecDeque::new();
        if read(48) > 0 {
            let pair = (read(536) > 0).then(|| {
                Pair(
                    (0..read(792))
                        .map(|i| {
                            let at = 3200 + 32 * ((i + read(784)) % 4) as usize;
                            a[at..at + 32].try_into().unwrap()
                        })
                        .collect(),
                )
            });
            rows.push_back((
                91,
                Epoch {
                    pending: data[0] != 0,
                    pair,
                },
            ));
        }
        let count = read(56);
        let mut store = if count == 0 {
            Epochs::Ring(rows)
        } else {
            let mut history: std::collections::BTreeMap<_, _> = rows.into_iter().collect();
            let key = data[75..107].try_into().unwrap();
            for epoch in 100..100 + count {
                history.insert(
                    epoch,
                    Epoch {
                        pending: true,
                        pair: Some(Pair(vec![key])),
                    },
                );
            }
            history.insert(
                1,
                Epoch {
                    pending: false,
                    pair: Some(Pair(vec![key])),
                },
            );
            history.insert(
                2,
                Epoch {
                    pending: true,
                    pair: Some(Pair(vec![[0; 32]])),
                },
            );
            Epochs::Tree(history)
        };
        let result = store
            .submit(
                91,
                77,
                data[74..].try_into().unwrap(),
                |e, k| match lookup_epoch(a[256..288].try_into().unwrap(), e, view)
                    .unwrap()
                    .admit(k, view)
                    .unwrap()
                {
                    MissingEpoch => {
                        print!("E155");
                        false
                    }
                    NonMember => false,
                    Member => true,
                },
                |v, k| v.0.contains(k),
                |event| match event {
                    Cleanup::Buffer { address, bytes } => print!("B{address}/{bytes}"),
                    _ => unreachable!(),
                },
            )
            .unwrap();
        let row = match &store {
            Epochs::Ring(rows) => rows.front().map(|r| &r.1),
            Epochs::Tree(rows) => rows.get(&91),
        };
        let pending = row.map_or(data[0], |r| r.pending as u8);
        print!("={pending}/{result}:{}", row.is_some() as u8);
        if let Some(pair) = row.and_then(|r| r.pair.as_ref()) {
            print!("/");
            for k in &pair.0 {
                print!("{:02x}", k[31])
            }
        }
        println!();
    }
}
