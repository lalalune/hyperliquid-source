mod tree;
use std::io::{self, Read};
fn main() {
    let mut input = io::stdin().lock();
    let mut key = [0; 8];
    let mut data = [0; 14 * 1024];
    while input.read_exact(&mut key).is_ok() {
        input.read_exact(&mut data).unwrap();
        let result = tree::search(&data, 8, u64::from_le_bytes(key)).unwrap();
        match result {
            tree::Entry::Occupied { node, height, slot } => println!("1 {node} {height} {slot}"),
            tree::Entry::Vacant { leaf, slot } => println!("0 {leaf} 0 {slot}"),
            tree::Entry::NoRoot => println!("0 0 0 0"),
        }
    }
}
