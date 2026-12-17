#[path = "../../../src/node115-tagged-count/copy_dispatch.rs"]
mod dispatch;
use dispatch::{copy_dispatch, CopyDispatch::*};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let row = line.unwrap();
        let mut words = row.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let [tag, left, right, cap, n] = std::array::from_fn(|_| words.next().unwrap());
        match copy_dispatch(tag, left, right, cap, n) {
            OutOfBounds { requested, remaining } => println!("bounds {requested} {remaining}"),
            Empty => println!("empty"),
            LengthOverflow => println!("overflow"),
            Allocate => println!("allocate"),
        }
    }
}
