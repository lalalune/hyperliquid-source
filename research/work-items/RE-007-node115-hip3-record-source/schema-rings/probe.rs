use node115_hip3_disabled_record::{Mode, sub_deployers, write_asset_caps};
use std::io::{Read, Write};
fn main() {
    let mut data = Vec::new();
    std::io::stdin().read_to_end(&mut data).unwrap();
    let mut input = data.as_slice();
    let mut out = std::io::BufWriter::new(std::io::stdout());
    while !input.is_empty() {
        let (schema, rest) = input.split_at(112);
        let n = usize::from_le_bytes(schema[..8].try_into().unwrap());
        let (slots, rest) = rest.split_at(n * 16);
        for mode in [Mode::Array, Mode::Map] {
            write_asset_caps(schema, slots, mode, |b| out.write_all(b).unwrap()).unwrap();
        }
        let (other, rest) = rest.split_at(n * 32);
        for row in sub_deployers(schema, other).unwrap() {
            out.write_all(row).unwrap();
        }
        input = rest;
    }
}
