use std::{collections::VecDeque, io::BufRead, net::Ipv4Addr};
mod candidate {
    use super::*;
    pub struct NvStreamCandidates {
        pub roots: Vec<Ipv4Addr>,
        pub queue: VecDeque<Ipv4Addr>,
    }
    include!("methods.rs");
}

fn ip(word: u64) -> Ipv4Addr {
    (word as u32).to_le_bytes().into()
}

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let n = fields.next().unwrap() as usize;
        let mut state = candidate::NvStreamCandidates {
            roots: fields.by_ref().take(n).map(ip).collect(),
            queue: VecDeque::new(),
        };
        let mut cursor = 0;
        let selected = state.next_ip(|| {
            cursor += 2;
            fields.next().unwrap()
        });
        print!("{cursor}");
        for addr in selected.into_iter().chain(state.queue) {
            print!(" {}", u32::from_le_bytes(addr.octets()));
        }
        println!();
    }
}
