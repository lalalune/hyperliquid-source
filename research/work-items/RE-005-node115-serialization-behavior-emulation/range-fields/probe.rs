// Independent sink for the existing node115 fork. Only the local Rust probe runs.
#[allow(dead_code)]
#[path = "../../../../src/bincode-fork/src/error.rs"]
mod error;
use error::AllowedEnumVariants;
use std::fmt::{self, Write};

#[derive(Default)]
struct Sink {
    fail: usize,
    writes: Vec<String>,
}

impl Write for Sink {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.writes
            .push(s.bytes().map(|b| format!("{b:02x}")).collect());
        if self.writes.len() == self.fail {
            Err(fmt::Error)
        } else {
            Ok(())
        }
    }
}

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mode = fields.next().unwrap();
        let fail = fields.next().unwrap().parse().unwrap();
        let values: Vec<u32> = fields.map(|s| s.parse().unwrap()).collect();
        let value = AllowedEnumVariants::Range {
            min: values[0],
            max: values[1],
        };
        let mut sink = Sink {
            fail,
            ..Sink::default()
        };
        let result = match mode {
            "pretty" => write!(&mut sink, "{value:#?}"),
            "compact" => write!(&mut sink, "{value:?}"),
            "lower" => write!(&mut sink, "{value:x?}"),
            "upper" => write!(&mut sink, "{value:X?}"),
            "lower_alt" => write!(&mut sink, "{value:#x?}"),
            "upper_alt" => write!(&mut sink, "{value:#X?}"),
            _ => unreachable!(),
        };
        println!("{} {}", u8::from(result.is_err()), sink.writes.join(","));
    }
}
