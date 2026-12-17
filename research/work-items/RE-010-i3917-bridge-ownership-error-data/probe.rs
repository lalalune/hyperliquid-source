// MIT. Independent bridge event declaration; public dependency-generated decoder.
#[path="jem_abi.rs"] mod jem_abi;
#[cfg(not(test))]
#[global_allocator] static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;
#[derive(serde::Deserialize, Debug, PartialEq)]
pub enum Event {
    Deposit, InvalidatedWithdrawal, RequestedWithdrawal, FinalizedWithdrawal,
    FinalizedValidatorSetUpdate, RequestedValidatorSetUpdateEvent,
}
#[no_mangle]
pub static IO_DROP: unsafe fn(*mut std::io::Error) = std::ptr::drop_in_place;
#[inline(never)]
pub fn decode(input: &[u8]) -> Result<Event, rmp_serde::decode::Error> {
    rmp_serde::from_slice(input)
}
fn main() {
    let _ = std::hint::black_box((decode(std::hint::black_box(b"\xa7Deposit")), IO_DROP));
}
#[cfg(test)] mod tests {
    use super::*;
    use std::io::{ErrorKind, Read};
    #[test] fn source_short_read_descriptor() {
        for n in 0..4 {
            let input = [0u8; 4];
            let mut reader = &input[..n];
            let mut out = [0xff; 4];
            let error = reader.read_exact(&mut out).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
            assert_eq!(error.to_string(), "failed to fill whole buffer");
            assert!(reader.is_empty());
        }
        let mut reader = &[1u8, 2, 3, 4][..];
        let mut out = [0u8; 4];
        reader.read_exact(&mut out).unwrap();
        assert_eq!(out, [1, 2, 3, 4]);
    }
    #[test] fn source_enum_error_variants() {
        use rmp_serde::decode::Error;
        assert!(matches!(decode(&[]), Err(Error::InvalidMarkerRead(_))));
        for (marker, width) in [(0xde, 2), (0xdf, 4)] {
            for n in 0..width {
                let mut wire = vec![marker]; wire.resize(n + 1, 0);
                match decode(&wire) {
                    Err(Error::InvalidDataRead(e)) => assert_eq!(e.kind(), ErrorKind::UnexpectedEof),
                    other => panic!("unexpected source result: {other:?}"),
                }
            }
        }
        assert_eq!(decode(b"\xa7Deposit").unwrap(), Event::Deposit);
        assert!(matches!(decode(&[0x80]), Err(Error::LengthMismatch(0))));
        assert!(matches!(decode(&[0x82]), Err(Error::LengthMismatch(2))));
    }
}
