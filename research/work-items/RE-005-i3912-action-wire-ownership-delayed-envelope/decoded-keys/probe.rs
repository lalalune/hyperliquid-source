use node115_signed_action_four_field::delayed_json::*;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let bytes: Vec<_> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        let r = read_delayed(&bytes, None, |field, s, _| {
            assert_eq!(s[0], b'0');
            print!("{}", field.map_or(6, |x| x as u8));
            Ok::<_, Syntax>(1)
        });
        match r {
            Ok(tail) => println!("/T{}", tail.len()),
            Err(EnvelopeError::Object(e)) => match e {
                ObjectError::Duplicate(f) => println!("/D{}", f as u8),
                ObjectError::Syntax(e) => println!("/S{}", e as u8),
                ObjectError::Key(e) => println!("/K{}", e as u8),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }
}
