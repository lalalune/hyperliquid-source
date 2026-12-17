//! std::thread::spawn for a closure of one word, kept out of line with its address taken.
use std::{hint::black_box, thread};

fn spawned(n: u64) -> thread::JoinHandle<Vec<u8>> { thread::spawn(move || vec![1; n as usize]) }

pub fn run() {
    let bytes = spawned(black_box(4)).join().unwrap();
    let more = spawned(black_box(bytes.len() as u64)).join().unwrap();
    black_box(&more);
    black_box(spawned as fn(u64) -> thread::JoinHandle<Vec<u8>>);
}
