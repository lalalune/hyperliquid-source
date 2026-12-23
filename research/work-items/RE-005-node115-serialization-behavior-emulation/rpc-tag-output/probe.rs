use bincode_fork::{
    Decode, DecoderImpl, SliceReader,
    de::{GossipResponseWire, GossipRpcRequest},
    standard,
};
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

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let request = words.next().unwrap() == "0";
        let wire = words.next().unwrap();
        let bytes: Vec<_> = wire
            .as_bytes()
            .chunks_exact(2)
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect();
        let mode = words.next().unwrap();
        let fail = words.next().unwrap().parse().unwrap();
        let mut decoder =
            DecoderImpl::new(SliceReader::new(&bytes), standard().with_limit_bytes(32));
        let error = if request {
            GossipRpcRequest::decode(&mut decoder).unwrap_err()
        } else {
            GossipResponseWire::decode(&mut decoder).unwrap_err()
        };
        print!(
            "{} {} ",
            decoder.reader().remaining().len(),
            decoder.bytes_read()
        );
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
