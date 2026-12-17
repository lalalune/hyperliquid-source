use prefix::{CursorState, dispatch_prefix};

fn main() {
    let mut scratch = core::array::from_fn(|i| 0x80 + i as u8);
    scratch[0] = 9;
    let mut cursor = CursorState {
        pointer: 0x1278,
        remaining: 0,
    };
    let descriptor = 0x64b0270u64;
    for low in 0..=255u64 {
        let r = prefix::step(cursor, 0x2000 + low, 0xc0, 0xa7, descriptor);
        assert_eq!(r.output.pair, Some([0xa7, low as u8]));
        assert_eq!(r.state, cursor);
    }
    println!("Empty input: all 256 SIL values passed with fixed data pointer 0x1278");
    for arg in std::env::args().skip(1) {
        let (index, value) = arg.split_once('=').unwrap();
        scratch[1] = index.parse().unwrap();
        for (count, byte, pair) in [
            (0, 0xc0, Some([0xa7, 0x40])),
            (1, 0xbf, Some([0xa0, 0x1f])),
            (1, 0xc0, None),
            (1, 0xc1, Some([0xc1, 1])),
        ] {
            cursor.remaining = count;
            let r = dispatch_prefix(scratch, cursor, 0x2040, byte, 0xa7, descriptor).unwrap();
            assert_eq!(r.state.pointer, cursor.pointer + count);
            assert_eq!(r.state.remaining, 0);
            if let Some(pair) = pair {
                let mut expected = scratch;
                expected[..3].copy_from_slice(&[if count == 0 { 0 } else { 2 }, pair[0], pair[1]]);
                expected[8..16].copy_from_slice(&descriptor.to_le_bytes());
                assert_eq!(r.discriminant, 134);
                assert_eq!(r.payload, Some(expected));
            } else {
                assert_eq!(r.discriminant, value.parse::<u64>().unwrap());
                assert_eq!(r.payload, None);
            }
        }
    }
    for prefix in [[8, 18], [9, 17], [9, 114]] {
        scratch[..2].copy_from_slice(&prefix);
        assert!(dispatch_prefix(scratch, cursor, 0x2040, 0xc0, 0, descriptor).is_none());
    }
    println!("Rust caller: 16 selected cases and 3 out-of-scope controls passed");
}
