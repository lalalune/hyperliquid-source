#[allow(dead_code)]
mod bits;
use bits::BitIteratorBE;
use std::io::{self, BufRead};

#[no_mangle]
#[inline(never)]
pub fn advance(it: &mut BitIteratorBE<&[u64]>) -> Option<bool> {
    it.next()
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let words: Vec<u64> = line.split_whitespace()
            .map(|x| u64::from_str_radix(x, 16).unwrap()).collect();
        let mut it = BitIteratorBE::new(words.as_slice());
        let mut trace = String::new();
        while let Some(bit) = advance(&mut it) {
            trace.push(if bit { '1' } else { '0' });
        }
        assert_eq!(trace.len(), 64 * words.len());
        let skipped: String = BitIteratorBE::without_leading_zeros(words.as_slice())
            .map(|b| if b { '1' } else { '0' }).collect();
        assert_eq!(trace.trim_start_matches('0'), skipped);
        println!("{skipped}");
    }
}
