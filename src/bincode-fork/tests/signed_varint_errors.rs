use bincode_fork::{Decode, DecodeError, DecoderImpl, IntegerType, IoReader, decode_from_slice, standard};
use std::io::Cursor;

#[test]
fn signed_i16_and_i32_varint_errors_report_signed_found_types() {
    for (marker, found_signed, found_unsigned) in [
        (252u8, IntegerType::I32, IntegerType::U32),
        (253u8, IntegerType::I64, IntegerType::U64),
        (254u8, IntegerType::I128, IntegerType::U128),
    ] {
        let short = [marker];
        let long = [marker, 0, 0, 0, 0, 0, 0, 0, 0];
        for buf in [&short[..], &long[..]] {
            assert_eq!(
                decode_from_slice::<i16>(buf, standard()),
                Err(DecodeError::InvalidIntegerType {
                    expected: IntegerType::I16,
                    found: found_signed,
                })
            );
            assert_eq!(
                decode_from_slice::<u16>(buf, standard()),
                Err(DecodeError::InvalidIntegerType {
                    expected: IntegerType::U16,
                    found: found_unsigned,
                })
            );
        }
        let mut dec = DecoderImpl::new(IoReader::new(Cursor::new(&long[..])), standard());
        assert_eq!(
            i16::decode(&mut dec),
            Err(DecodeError::InvalidIntegerType {
                expected: IntegerType::I16,
                found: found_signed,
            })
        );
    }

    for (marker, found_signed, found_unsigned) in [
        (253u8, IntegerType::I64, IntegerType::U64),
        (254u8, IntegerType::I128, IntegerType::U128),
    ] {
        let slow = [marker, 0, 0, 0];
        let fast = [marker, 0, 0, 0, 0];
        for buf in [&slow[..], &fast[..]] {
            assert_eq!(
                decode_from_slice::<i32>(buf, standard()),
                Err(DecodeError::InvalidIntegerType {
                    expected: IntegerType::I32,
                    found: found_signed,
                })
            );
            assert_eq!(
                decode_from_slice::<u32>(buf, standard()),
                Err(DecodeError::InvalidIntegerType {
                    expected: IntegerType::U32,
                    found: found_unsigned,
                })
            );
        }
        let mut dec = DecoderImpl::new(IoReader::new(Cursor::new(&fast[..])), standard());
        assert_eq!(
            i32::decode(&mut dec),
            Err(DecodeError::InvalidIntegerType {
                expected: IntegerType::I32,
                found: found_signed,
            })
        );
    }
}
