use node115_order_group_admission::conversion::after_lookup;
use std::io::{self, Read, Write};

fn main() {
    let mut cases = Vec::new();
    io::stdin().read_to_end(&mut cases).unwrap();
    let mut out = io::stdout().lock();
    for case in cases.chunks_exact(280) {
        let result = after_lookup(
            case[..56].try_into().unwrap(),
            case[56..168].try_into().unwrap(),
            case[168..].try_into().unwrap(),
        );
        out.write_all(&[result.is_ok() as u8]).unwrap();
        out.write_all(&result.unwrap_or_else(|e| e)).unwrap();
    }
}
