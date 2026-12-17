use node115_msgpack_number_identifier::{decode, Copy, Decoded, ResultValue, Unexpected};

const ALL_COPIES: [Copy; 5] = [Copy::N1, Copy::N2, Copy::N3, Copy::N4, Copy::N5];

#[test]
fn exact_variant_bounds_across_all_five_copies_and_unsigned_widths() {
    for copy in ALL_COPIES {
        let count = copy.variant_count();
        let last = u64::from(count - 1);
        let first_oob = u64::from(count);

        // FixPos (marker 0)
        assert_eq!(
            decode(copy, 0, last as u8, &[0xde, 0xad]),
            Decoded {
                value: ResultValue::Variant(last),
                consumed: 0,
            }
        );
        assert_eq!(
            decode(copy, 0, first_oob as u8, &[]),
            Decoded {
                value: ResultValue::InvalidValue {
                    unsigned: first_oob,
                    variant_count: count,
                },
                consumed: 0,
            }
        );

        // u8 / u16 / u32 / u64 big-endian markers (0xcc..=0xcf)
        assert_eq!(
            decode(copy, 0xcc, 0, &[last as u8, 0xff]),
            Decoded {
                value: ResultValue::Variant(last),
                consumed: 1,
            }
        );
        assert_eq!(
            decode(copy, 0xcd, 0, &(first_oob as u16).to_be_bytes()),
            Decoded {
                value: ResultValue::InvalidValue {
                    unsigned: first_oob,
                    variant_count: count,
                },
                consumed: 2,
            }
        );
        assert_eq!(
            decode(copy, 0xce, 0, &(last as u32).to_be_bytes()),
            Decoded {
                value: ResultValue::Variant(last),
                consumed: 4,
            }
        );
        assert_eq!(
            decode(copy, 0xcf, 0, &u64::MAX.to_be_bytes()),
            Decoded {
                value: ResultValue::InvalidValue {
                    unsigned: u64::MAX,
                    variant_count: count,
                },
                consumed: 8,
            }
        );
    }
}

#[test]
fn short_payloads_report_exact_node115_eof_addresses_and_consumed_bytes() {
    let cases = [
        (0xccu8, 1usize),
        (0xcd, 2),
        (0xce, 4),
        (0xcf, 8),
        (0xd0, 1),
        (0xd1, 2),
        (0xd2, 4),
        (0xd3, 8),
        (0xca, 4),
        (0xcb, 8),
    ];
    for copy in ALL_COPIES {
        let expected_addr = match copy {
            Copy::N1 => 0x63f8470,
            _ => 0x64622f0,
        };
        assert_eq!(copy.eof_error_address(), expected_addr);
        for (marker, width) in cases {
            for len in 0..width {
                let buf = vec![0xab; len];
                assert_eq!(
                    decode(copy, marker, 0x77, &buf),
                    Decoded {
                        value: ResultValue::UnexpectedEof {
                            error_address: expected_addr,
                        },
                        consumed: len,
                    },
                    "copy={copy:?} marker={marker:#x} len={len}"
                );
            }
        }
    }
}

#[test]
fn signed_integers_sign_extend_across_all_widths() {
    // FixNeg (marker 0xe0): data 0xff -> -1i64, data 0xe0 -> -32i64
    assert_eq!(
        decode(Copy::N2, 0xe0, 0xff, &[]).value,
        ResultValue::InvalidType(Unexpected::Signed(u64::MAX))
    );
    assert_eq!(
        decode(Copy::N2, 0xe0, 0xe0, &[]).value,
        ResultValue::InvalidType(Unexpected::Signed((-32i64) as u64))
    );
    // i8/i16/i32/i64 minimums and positives
    assert_eq!(
        decode(Copy::N2, 0xd0, 0, &[0x80]),
        Decoded {
            value: ResultValue::InvalidType(Unexpected::Signed((i8::MIN as i64) as u64)),
            consumed: 1,
        }
    );
    assert_eq!(
        decode(Copy::N2, 0xd1, 0, &i16::MIN.to_be_bytes()),
        Decoded {
            value: ResultValue::InvalidType(Unexpected::Signed((i16::MIN as i64) as u64)),
            consumed: 2,
        }
    );
    assert_eq!(
        decode(Copy::N2, 0xd2, 0, &i32::MIN.to_be_bytes()),
        Decoded {
            value: ResultValue::InvalidType(Unexpected::Signed((i32::MIN as i64) as u64)),
            consumed: 4,
        }
    );
    assert_eq!(
        decode(Copy::N2, 0xd3, 0, &i64::MIN.to_be_bytes()),
        Decoded {
            value: ResultValue::InvalidType(Unexpected::Signed(i64::MIN as u64)),
            consumed: 8,
        }
    );
    // Positive i8 does not sign-extend upper bits
    assert_eq!(
        decode(Copy::N2, 0xd0, 0, &[0x7f]).value,
        ResultValue::InvalidType(Unexpected::Signed(0x7f))
    );
}

#[test]
fn unit_bool_and_float_bit_promotions() {
    assert_eq!(
        decode(Copy::N1, 0xc0, 0x99, &[1, 2]),
        Decoded {
            value: ResultValue::InvalidType(Unexpected::Unit),
            consumed: 0,
        }
    );
    assert_eq!(
        decode(Copy::N1, 0xc2, 0, &[]),
        Decoded {
            value: ResultValue::InvalidType(Unexpected::Bool(false)),
            consumed: 0,
        }
    );
    assert_eq!(
        decode(Copy::N1, 0xc3, 0, &[]),
        Decoded {
            value: ResultValue::InvalidType(Unexpected::Bool(true)),
            consumed: 0,
        }
    );
    // f32 (-0.0, -inf, subnormal) promoted to f64 bits
    for f in [-0.0f32, f32::INFINITY, f32::NEG_INFINITY, f32::from_bits(1)] {
        let got = decode(Copy::N3, 0xca, 0, &f.to_be_bytes());
        assert_eq!(
            got,
            Decoded {
                value: ResultValue::InvalidType(Unexpected::Float(f64::from(f).to_bits())),
                consumed: 4,
            }
        );
    }
    // f64 preserves exact raw bit pattern including custom NaN payload
    let nan_bits = 0x7ff8_1234_5678_9abcu64;
    assert_eq!(
        decode(Copy::N4, 0xcb, 0, &nan_bits.to_be_bytes()),
        Decoded {
            value: ResultValue::InvalidType(Unexpected::Float(nan_bits)),
            consumed: 8,
        }
    );
}

#[test]
fn non_scalar_markers_pass_through_without_consuming_payload() {
    for marker in [0x01u8, 0x80, 0x90, 0xa0, 0xc1, 0xc4, 0xd4, 0xd9, 0xdf, 0xff] {
        assert_eq!(
            decode(Copy::N5, marker, 0x3c, &[0x11, 0x22, 0x33]),
            Decoded {
                value: ResultValue::PassThrough { marker, data: 0x3c },
                consumed: 0,
            }
        );
    }
}
