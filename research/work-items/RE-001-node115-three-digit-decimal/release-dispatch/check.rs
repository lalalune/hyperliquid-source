use decimal::{CopyRelease::*, CopyTable, SharedCopy, write_named_header};
fn main() {
    let args: Vec<_> = std::env::args()
        .skip(1)
        .map(|s| u64::from_str_radix(&s, 16).unwrap())
        .collect();
    let [mask, control, even, odd] = args[..] else {
        panic!()
    };
    let mut n = 0;
    let values = [
        0,
        1,
        2,
        23,
        24,
        0xfff,
        0x1000,
        0x1001,
        i64::MAX as u64,
        1 << 63,
        u64::MAX - 1,
        u64::MAX,
    ];
    for (table, address, bits) in [
        (CopyTable::Even, even, mask),
        (CopyTable::Odd, odd, u64::MAX),
    ] {
        assert_eq!(table.address(), address);
        for owner in [1u64, 0x1235, u64::MAX] {
            let base = owner & bits;
            for delta in values {
                for len in values {
                    let wide = delta as u128 + len as u128;
                    let expected = match wide >> 63 {
                        0 => Direct(base, wide as u64),
                        1 => NegativeSize,
                        _ => LengthCarry,
                    };
                    assert_eq!(
                        table.release(owner, base.wrapping_add(delta), len, None),
                        Some(expected)
                    );
                    n += 1;
                }
            }
        }
        for refs in values {
            for cap in values {
                let mut state = SharedCopy {
                    data: 0x7000,
                    capacity: cap,
                    references: refs,
                };
                let expected = if refs != 1 {
                    Retained
                } else if (cap as i64) < 0 {
                    NegativeSize
                } else {
                    Last {
                        payload: (0x7000, cap),
                        control: (0x8000, control),
                    }
                };
                assert_eq!(
                    table.release(0x8000, 7, 8, Some(&mut state)),
                    Some(expected)
                );
                assert_eq!(state.references, refs.wrapping_sub(1));
                n += 1;
            }
        }
    }
    println!("callback cases {n}");
    let mut calls = 0;
    for ptr in [0x1000u64, 0x1001] {
        let token = ptr.try_into().unwrap();
        for len in [1, 64, 65, 65535, 65536] {
            for name in [&vec![b'x'; len][..], b"host", b"BAD"] {
                for value in [b"\n", b"v"] {
                    let (copy, result) =
                        write_named_header(name, value, token, token, [0; 32], &mut [0; 65]);
                    let expected = (name[0] == b'x' && len <= 65535 && value == b"\n")
                        .then_some(Direct(ptr, len as u64));
                    assert_eq!(result.rejected_name_release(copy, token), expected);
                    calls += usize::from(expected.is_some());
                }
            }
        }
    }
    println!("60 caller cases, {calls} custom releases");
}
