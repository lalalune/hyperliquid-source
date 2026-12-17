use node115_staking_projection::profiles::{
    submit::{Cleanup, submit_epoch},
    vote::*,
};
use std::io::{self, Read};
struct Pair {
    q: u8,
    words: Records,
    tag: u64,
}
impl Votes for Pair {
    fn quorum(&mut self, e: u64) -> bool {
        print!("Q{e}");
        let yes = self.q & 1 != 0;
        self.q >>= 1;
        yes
    }
    fn insert(&mut self, k: &[u8; 32]) {
        print!("I");
        for b in k {
            print!("{b:02x}")
        }
    }
    fn records(&self) -> Records {
        self.words
    }
    fn clone_sequence(&mut self, b: bool) -> [u64; 4] {
        print!("S{}", b as u8);
        [if b { 0 } else { self.tag }, 123, 4, 5]
    }
    fn clone_tree(&mut self, b: bool, r: u64, h: u64) -> [u64; 3] {
        print!("T{}{r}/{h}", b as u8);
        [r + 9, h, 7]
    }
}
fn main() {
    let mut data = [0; 107 + 8192];
    let mut input = io::stdin().lock();
    while input.read_exact(&mut data).is_ok() {
        let (data, arena) = data.split_at(107);
        let mut pending = data[0] != 0;
        let read = |i: usize| u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
        let mut pair = Pair {
            q: data[1],
            tag: read(2),
            words: std::array::from_fn(|i| std::array::from_fn(|j| read(10 + i * 32 + j * 8))),
        };
        let mut malformed = false;
        let ok = submit_epoch(
            91,
            data[74..].try_into().unwrap(),
            |_, p, _| {
                let rec = update_vote(p, 77, |key| {
                    use node115_validator_epoch_ring::{Admission::*, lookup_epoch};
                    let view = |addr: u64| arena.get(addr.checked_sub(0x600000000)? as usize..);
                    let epoch =
                        lookup_epoch(arena[256..288].try_into().unwrap(), 77, view).unwrap();
                    match epoch.admit(key, view).unwrap() {
                        MissingEpoch => {
                            print!("E155");
                            None
                        }
                        NonMember => None,
                        Member => Some((&mut pending, &mut pair)),
                    }
                });
                malformed = rec.is_none();
                rec.unwrap_or(REJECTED)
            },
            |event| match event {
                Cleanup::Buffer { address, bytes } => print!("B{address}/{bytes}"),
                Cleanup::Drain { second, tree } => {
                    let [r, h, n] = tree.unwrap_or_default();
                    print!("D{}{r}/{h}/{n}", second as u8)
                }
            },
        );
        println!("={}/{}", pending as u8, if malformed { 2 } else { ok });
    }
}
