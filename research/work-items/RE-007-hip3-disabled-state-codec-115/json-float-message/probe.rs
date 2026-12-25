use codec::UnexpectedNumberKind::*;
use std::io::BufRead;
fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let (tag, raw) = line.split_once(' ').unwrap();
        let kind = match tag {
            "1" => Unsigned,
            "2" => Signed,
            "3" => Float,
            _ => panic!(),
        };
        println!("{}", kind.unit_type_message(raw.parse().unwrap()));
    }
}
