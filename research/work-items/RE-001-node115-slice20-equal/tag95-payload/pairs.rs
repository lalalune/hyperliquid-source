#[allow(dead_code)]
mod native {
    include!("../tag95-native/run.rs");
    pub fn collection(input: &mut impl Read) -> Items {
        read(input)
    }
}
use node115_slice20_equal::tag95_payload::Payload::{self, *};
use std::io::{Read, Write};

fn payload(input: &mut impl Read) -> Payload {
    let mut buf = [0; 21];
    input.read_exact(&mut buf).unwrap();
    match buf[0] {
        0 => Key(buf[1..].try_into().unwrap()),
        1 => Byte1(buf[1]),
        2 => Collection(native::collection(input)),
        3 => Slot3,
        4 => Slot4,
        5 => Byte5(buf[1]),
        _ => unreachable!(),
    }
}

fn main() {
    let mut bytes = Vec::new();
    std::io::stdin().read_to_end(&mut bytes).unwrap();
    let mut input = bytes.as_slice();
    let mut output = Vec::new();
    while !input.is_empty() {
        let left = payload(&mut input);
        let right = payload(&mut input);
        output.push(left.retain_match(right).is_some() as u8);
    }
    std::io::stdout().write_all(&output).unwrap();
}
