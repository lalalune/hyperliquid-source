#[path = "../../../src/node115-host-ip-gates/collection.rs"]
mod collection;
use collection::{collection_step, CollectionStep::*};
use node115_host_ip_gates::{admission, read_ipv4, Admission};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split('\t');
        let height = fields.next().unwrap().parse().unwrap();
        let input = fields.next().unwrap().as_bytes();
        let mut cursor = input;
        let ok = read_ipv4(&mut cursor).is_some();
        assert_eq!(
            admission(input.len() as u64, ok as u8, cursor.len() as u64),
            Admission::Collect
        );
        let keys: Vec<_> = fields.map(str::as_bytes).collect();
        match collection_step(input, &keys, height) {
            Match(i) => println!("match {i}"),
            LeafGap(i) => println!("gap {i}"),
            Descend { edge, height } => println!("child {edge} {height}"),
        }
    }
}
