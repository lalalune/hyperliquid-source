use node115_signed_action_four_field::delayed_json::{read_map, ObjectError::*};
use std::borrow::Cow;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let data: Vec<_> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        let result = read_map(
            &data,
            |s| {
                let n = s[1..].iter().position(|b| *b == b'"').ok_or(())? + 1;
                Ok((Cow::Borrowed(&s[1..n]), n + 1))
            },
            |_, s| if s.starts_with(b"0") { Ok(1) } else { Err(()) },
        );
        match result {
            Err(Syntax(e)) => println!("{}", e as u8),
            Err(Key(())) => println!("key"),
            Err(Value(_, ())) => println!("value"),
            Err(Missing(f)) => println!("missing {f:?}"),
            Ok(tail) => println!("ok {}", tail.len()),
            err => panic!("{err:?}"),
        }
    }
}
