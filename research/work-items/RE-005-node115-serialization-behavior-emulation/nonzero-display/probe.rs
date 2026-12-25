use bincode_fork::{Decode, DecodeError, DecoderImpl, IntegerType, SliceReader, standard};
use std::fmt::{self, Write};
use std::num::*;

struct Sink(usize, Vec<String>);
impl Write for Sink {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.1
            .push(text.bytes().map(|b| format!("{b:02x}")).collect());
        if self.1.len() == self.0 {
            Err(fmt::Error)
        } else {
            Ok(())
        }
    }
}

fn diagnostic(n: u8) -> DecodeError {
    let mut d = DecoderImpl::new(SliceReader::new(&[0]), standard());
    match n {
        0 => NonZeroU8::decode(&mut d).unwrap_err(),
        1 => NonZeroU16::decode(&mut d).unwrap_err(),
        2 => NonZeroU32::decode(&mut d).unwrap_err(),
        3 => NonZeroU64::decode(&mut d).unwrap_err(),
        4 => NonZeroU128::decode(&mut d).unwrap_err(),
        5 => NonZeroUsize::decode(&mut d).unwrap_err(),
        6 => NonZeroI8::decode(&mut d).unwrap_err(),
        7 => NonZeroI16::decode(&mut d).unwrap_err(),
        8 => NonZeroI32::decode(&mut d).unwrap_err(),
        9 => NonZeroI64::decode(&mut d).unwrap_err(),
        10 => NonZeroI128::decode(&mut d).unwrap_err(),
        11 => NonZeroIsize::decode(&mut d).unwrap_err(),
        12 => DecodeError::NonZeroTypeIsZero {
            non_zero_type: IntegerType::Reserved,
        },
        _ => unreachable!(),
    }
}

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let error = diagnostic(words.next().unwrap().parse().unwrap());
        let mode = words.next().unwrap();
        let mut sink = Sink(words.next().unwrap().parse().unwrap(), vec![]);
        let result = match mode {
            "0" => write!(&mut sink, "{error:?}"),
            "1" => write!(&mut sink, "{error:#?}"),
            "2" => write!(&mut sink, "{error}"),
            "3" => write!(&mut sink, "{error:#}"),
            _ => unreachable!(),
        };
        println!("{} {}", u8::from(result.is_err()), sink.1.join(","));
    }
}
