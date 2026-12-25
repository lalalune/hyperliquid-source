// MIT. Independent wire-shape probe, using the local build's type parser.
use alloy_primitives::{Address, Bytes};
use alloy_sol_types::{sol, SolType};
use std::io::{self, Write};

type Record = sol!((bytes, uint64[], uint64, address, address, uint8, uint8, int8));

fn main() {
    for (len, count, flags, last) in [
        (0, 0, 0, 0x80u8),
        (1, 1, 1, 0x7f),
        (31, 3, 2, 0xff),
        (32, 4, 3, 0x80),
        (33, 5, 3, 0x7f),
    ] {
        let field = |bit: u8, start: u8| {
            Address::from(if flags & bit != 0 {
                std::array::from_fn(|i| start + i as u8)
            } else {
                [0; 20]
            })
        };
        let record = (
            Bytes::from(vec![0x55; len]),
            (0..count).map(|i| u64::MAX - i).collect::<Vec<_>>(),
            0x1020304050607080u64,
            field(1, 1),
            field(2, 21),
            0x81u8,
            0x42u8,
            if flags & 2 != 0 { last as i8 } else { 0 },
        );
        io::stdout().write_all(&Record::abi_encode(&record)).unwrap();
    }
}
