// MIT. An explicit error-constructor boundary, not a recovered helper.
#[path = "candidate.rs"] mod candidate;
use std::io::{self, BufRead};
use std::sync::atomic::{AtomicUsize, Ordering};
static CALLS: AtomicUsize = AtomicUsize::new(0);
#[no_mangle]
pub fn unknown_variant(value: &str, expected: &'static [&'static str]) -> u64 {
    assert_eq!(expected, ["Na", "UserDisabled", "ValidatorDisabled", "m"]);
    CALLS.fetch_add(1, Ordering::SeqCst);
    value.bytes().fold(u64::MAX, |x, b| x.rotate_left(7) ^ u64::from(b))
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let bytes: Vec<u8> = line.as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(),16).unwrap()).collect();
        let text = std::str::from_utf8(&bytes).unwrap();
        CALLS.store(0, Ordering::SeqCst);
        match candidate::visit(text) {
            Ok(tag) => println!("ok {} {}", tag as u8, CALLS.load(Ordering::SeqCst)),
            Err(error) => println!("err {} {}", error, CALLS.load(Ordering::SeqCst)),
        }
    }
}
