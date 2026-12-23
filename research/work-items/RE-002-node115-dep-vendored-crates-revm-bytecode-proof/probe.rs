extern crate self as primitives;
type Bytes = Vec<u8>;
struct JumpTable(bitvec::vec::BitVec<u8>);
impl JumpTable {
    fn new(bits: bitvec::vec::BitVec<u8>) -> Self {
        Self(bits)
    }
}
mod opcode {
    pub const STOP: u8 = 0;
    pub const PUSH1: u8 = 0x60;
    pub const JUMPDEST: u8 = 0x5b;
    pub const DUPN: u8 = 0xe6;
}
mod analysis {
    include!(env!("ANALYSIS_RS"));
}
fn main() {
    use std::io::BufRead;
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let input = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        let (map, code) = analysis::analyze_legacy(input);
        for slice in [map.0.as_raw_slice(), &code] {
            for b in slice {
                print!("{b:02x}");
            }
            print!("|");
        }
        println!();
    }
}
