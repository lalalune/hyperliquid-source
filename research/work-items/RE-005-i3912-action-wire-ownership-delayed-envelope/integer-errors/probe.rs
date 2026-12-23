use node115_signed_action_four_field::delayed_json::{read_detailed, EnvelopeError::*};
use node115_signed_action_four_field::delayed_json::{read_unexpected_number, Unexpected};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let bytes: Vec<_> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        match read_detailed::<()>(
            &bytes,
            std::num::NonZeroU8::new(1),
            |_| panic!(),
            |_, _, _| panic!(),
        ) {
            Err(UnexpectedInput(Unexpected::NumberReader)) => {
                match read_unexpected_number(&bytes) {
                    Ok(n) => println!("{n:?}"),
                    Err(s) => println!("{}", s as u8),
                }
            }
            x => panic!("{x:?}"),
        }
    }
}
