use bincode_fork::{AllowedEnumVariants, Decode, DecodeError, DecoderImpl, SliceReader, standard};
use std::fmt::{self, Write};

struct Sink(usize, Vec<String>);
impl Sink {
    fn record(&mut self, kind: char, text: &str) -> fmt::Result {
        let hex: String = text.bytes().map(|b| format!("{b:02x}")).collect();
        self.1.push(format!("{kind}{hex}"));
        if self.1.len() == self.0 {
            Err(fmt::Error)
        } else {
            Ok(())
        }
    }
}
impl Write for Sink {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.record('s', text)
    }
    fn write_char(&mut self, c: char) -> fmt::Result {
        self.record('c', &c.to_string())
    }
}

fn diagnostic(found: u32, kind: u32, values: &[u32]) -> DecodeError {
    if kind == 0 {
        assert_eq!(values, [0, 1]);
        let input = found.to_le_bytes();
        let mut decoder = DecoderImpl::new(
            SliceReader::new(&input),
            standard().with_fixed_int_encoding(),
        );
        return Result::<u8, u8>::decode(&mut decoder).unwrap_err();
    }
    let allowed = match values {
        [] => &AllowedEnumVariants::Allowed(&[]),
        [0] => &AllowedEnumVariants::Allowed(&[0]),
        [17, 17, 3, u32::MAX] => &AllowedEnumVariants::Allowed(&[17, 17, 3, u32::MAX]),
        _ => unreachable!(),
    };
    DecodeError::UnexpectedVariant {
        type_name: "Result",
        allowed,
        found,
    }
}

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace().rev();
        let fail = words.next().unwrap().parse().unwrap();
        let mode = words.next().unwrap();
        let args: Vec<u32> = words.rev().map(|w| w.parse().unwrap()).collect();
        let error = diagnostic(args[0], args[1], &args[2..]);
        let mut sink = Sink(fail, vec![]);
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
