use node115_raw_response_translation::value::{Stop, Value, read};
use std::{
    borrow::Cow,
    io::{self, BufRead},
};

fn main() {
    for row in io::stdin().lock().lines() {
        let row = row.unwrap();
        let (mode, hex) = row.split_once(' ').unwrap();
        let buf: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        match read(&buf, mode.parse().unwrap()) {
            Ok((Value::Bool(v), at)) => println!("0 {at} {}", u8::from(v)),
            Ok((Value::Null, at)) => println!("18 {at}"),
            Ok((Value::Bytes(v), at)) => {
                let tag = if matches!(v, Cow::Borrowed(_)) {
                    13
                } else {
                    12
                };
                print!("{tag} {at} ");
                for byte in v.iter() {
                    print!("{byte:02x}");
                }
                println!();
            }
            Err(Stop::Syntax { code, cursor }) => println!("22 {cursor} {code}"),
            Err(Stop::BeforeNumber { negative, cursor }) => {
                println!("number {cursor} {}", u8::from(!negative))
            }
            Err(Stop::BeforeContainer { cursor }) => println!("container {cursor}"),
            Err(Stop::InvalidCursor) => panic!(),
        }
    }
}
