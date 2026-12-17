use node115_raw_response_translation::{
    collect::{Content, Entries, Halt, before_selection},
    value::{Stop, Value},
};
use std::{
    borrow::Cow,
    io::{self, BufRead},
};

fn bytes(v: &Cow<'_, [u8]>) {
    print!("{}:", if matches!(v, Cow::Owned(_)) { 12 } else { 13 });
    for x in v.iter() {
        print!("{x:02x}");
    }
}

fn dump(rows: &Entries<'_>) {
    print!("[");
    for (k, v) in rows {
        bytes(k);
        print!("=");
        match v {
            Content::Signed(_) | Content::Unsigned(_) | Content::FloatBits(_) => {
                panic!("outside fixtures")
            }
            Content::Array(_) => panic!("outside object fixtures"),
            Content::Object(inner) => {
                print!("21");
                dump(inner);
            }
            Content::Scalar(Value::Null) => print!("18"),
            Content::Scalar(Value::Bool(x)) => print!("0:{}", u8::from(*x)),
            Content::Scalar(Value::Bytes(x)) => bytes(x),
        }
        print!(";");
    }
    print!("]");
}

fn main() {
    for line in io::stdin().lock().lines() {
        let hex = line.unwrap();
        let buf: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        match before_selection(&buf) {
            Ok((rows, at)) => {
                print!("{at} ");
                dump(&rows);
                println!();
            }
            Err(Halt::Value(Stop::Syntax { code, cursor })) => println!("error {cursor} {code}"),
            other => panic!("{other:?}"),
        }
    }
}
