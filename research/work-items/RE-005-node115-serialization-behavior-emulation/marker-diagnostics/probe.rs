use bincode_fork::{DecoderImpl, SliceReader, standard};
use std::fmt::{self, Write};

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

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let kind = words.next().unwrap();
        let mut read = || words.next().unwrap().parse::<usize>().unwrap();
        let (tag, len, pretty, fail) = (read(), read(), read(), read());
        let mut input = vec![0xab; len];
        input[0] = tag as u8;
        let width = if kind == "u32" { 4 } else { 8 };
        let config = if len == 1 {
            standard()
        } else {
            standard().with_limit_bytes(width + 7)
        };
        let mut d = DecoderImpl::with_initial_bytes_read(SliceReader::new(&input), config, 7);
        let error = match kind {
            "u32" => d.read_u32().unwrap_err(),
            "u64" => d.read_u64().unwrap_err(),
            "usize" => d.read_usize().unwrap_err(),
            _ => unreachable!(),
        };
        let mut sink = Sink(fail, vec![]);
        let result = if pretty == 1 {
            write!(&mut sink, "{error:#?}")
        } else {
            write!(&mut sink, "{error:?}")
        };
        println!(
            "{} {} {} {}",
            len - d.reader().remaining().len(),
            d.bytes_read(),
            u8::from(result.is_err()),
            sink.1.join(",")
        );
    }
}
