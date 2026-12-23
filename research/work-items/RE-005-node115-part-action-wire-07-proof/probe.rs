use node115_msgpack_number_identifier::{Caller, Decoded, ResultValue::*, Unexpected};
use std::io::{self, BufRead};

fn main() {
    let mut count = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<_> = line.split_whitespace().collect();
        let caller = Caller::from_entry(fields[0].parse().unwrap()).unwrap();
        let wire: Vec<u8> = fields[2..].iter().map(|v| v.parse().unwrap()).collect();
        let (peek, input) = match (fields[1], wire.as_slice()) {
            ("peek", [b, rest @ ..]) => (Some(*b), rest),
            ("fresh", bytes) => (None, bytes),
            _ => panic!("bad case"),
        };
        match caller.decode_scalar(peek, input) {
            None => println!("other"),
            Some(Decoded { value, consumed }) => {
                let tag = match value {
                    Variant(v) => format!("ok {v}"),
                    InvalidValue {
                        unsigned,
                        variant_count,
                    } => format!("range {unsigned} {variant_count}"),
                    InvalidType(Unexpected::Signed(v)) => format!("signed {}", v as i64),
                    InvalidType(Unexpected::Bool(v)) => format!("bool {}", u8::from(v)),
                    InvalidType(Unexpected::Unit) => "unit".to_owned(),
                    UnexpectedEof { error_address } => format!("eof {error_address:#x}"),
                    other => panic!("{line} unexpected {other:?}"),
                };
                println!("{tag} {consumed}");
            }
        }
        count += 1;
    }
    eprintln!("Rust cases {count}");
}
