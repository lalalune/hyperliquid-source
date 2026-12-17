use evm::system::{decode_integer_read, IntegerReadError::*, IntegerReadInput::*};

fn main() {
    let mut checked = 0;
    for line in std::fs::read_to_string(std::env::args().nth(1).unwrap())
        .unwrap()
        .lines()
    {
        let key = u16::from_str_radix(&line[..4], 16).unwrap();
        let schema = line.split_whitespace().last().unwrap();
        let len = if schema.contains(',') { 64 } else { 32 };
        for n in 0..len {
            assert_eq!(
                decode_integer_read(key, &vec![255; n]),
                Some(Err(Truncated))
            );
            checked += 1;
        }
        for i in 0..=len {
            for v in 0u8..=255 {
                let mut bytes = vec![0; len + 1];
                bytes[i] = v;
                let bit = |end: usize| (v as u64) << (8 * (end - 1 - i));
                let want = match schema {
                    "(uint32)" if i < 28 && v != 0 => Err(NonCanonical),
                    "(uint32)" => Ok(Index(if (28..32).contains(&i) {
                        bit(32) as u32
                    } else {
                        0
                    })),
                    "(uint64)" if i < 24 && v != 0 => Err(NonCanonical),
                    "(uint64)" => Ok(Value(if (24..32).contains(&i) { bit(32) } else { 0 })),
                    "(address,uint64)" if (i < 12 || (32..56).contains(&i)) && v != 0 => {
                        Err(NonCanonical)
                    }
                    "(address,uint64)" => {
                        let mut addr = [0; 20];
                        if (12..32).contains(&i) {
                            addr[i - 12] = v;
                        }
                        Ok(AddressAndValue(
                            addr,
                            if (56..64).contains(&i) { bit(64) } else { 0 },
                        ))
                    }
                    _ => panic!("unknown descriptor"),
                };
                assert_eq!(decode_integer_read(key, &bytes), Some(want));
                checked += 1;
            }
        }
    }
    println!("descriptor cases {checked} passed");
}
