extern crate arrayvec;
use arrayvec::{ArrayString, ArrayVec, CapacityError};

fn main() {
    let mut digits = ArrayVec::<char, 32>::new();
    let mut output = ArrayString::<32>::new();
    for _ in 0..32 {
        digits.push('0');
        output.push('0');
    }
    let error: CapacityError<char> = digits.try_push('7').unwrap_err();
    assert_eq!(output.try_push('8').unwrap_err().element(), '8');
    println!("{} {} {:?} {}", digits.len(), output.len(), error, error.element());
}
