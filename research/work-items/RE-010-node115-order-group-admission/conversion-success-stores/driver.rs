use node115_order_group_admission::conversion::Converted;
use std::io::{self, Read, Write};
fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    assert_eq!(data.len() % 208, 0);
    for case in data.chunks_exact(208) {
        let get = |i: usize| u64::from_le_bytes(case[i..i + 8].try_into().unwrap());
        let state = Converted {
            asset: get(0),
            price: get(8),
            lots: get(16),
            size_step: get(24),
            trigger_price: get(32),
        };
        let out = state.success(
            case[40..96].try_into().unwrap(),
            case[96..].try_into().unwrap(),
        );
        io::stdout().write_all(&out).unwrap();
    }
}
