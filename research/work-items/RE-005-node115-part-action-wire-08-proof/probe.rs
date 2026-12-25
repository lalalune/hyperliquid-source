#[path = "../../../src/node115-noop-preimage/src/native.rs"]
mod native;
use native::{agent_fields, native_preimage};
use std::io::{self, BufRead};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (selector, input) = line.split_once(' ').unwrap();
        let bytes: Vec<_> = (0..input.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&input[i..i + 2], 16).unwrap())
            .collect();
        let value = native_preimage(&bytes).unwrap();
        let fields = agent_fields(&value, selector.parse().unwrap());
        println!(
            "{} {} {} {}",
            hex(value.as_bytes()),
            hex(&fields.connection_id),
            fields.source,
            fields.chain_id
        );
    }
}
