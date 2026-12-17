//! Both comparison builds must agree with the existing #115 state model.
use bincode_fork::{Configuration, DecodeError, DecoderImpl, SliceReader};
use reader::{Error, Reader};

fn read(bytes: &[u8], limit: Option<usize>, charged: usize) {
    let mut state = DecoderImpl {
        config: Configuration { limit },
        reader: SliceReader { slice: bytes },
        bytes_read: charged,
    };
    let mut model = Reader::new(bytes, limit.map(|n| n as u64), charged as u64);
    let result = limbs::decode(&mut state).map_err(|e| match e {
        DecodeError::UnexpectedEnd { additional } => Error::UnexpectedEnd {
            additional: additional as u64,
        },
        DecodeError::InvalidIntegerType { expected, found } => Error::Invalid {
            expected_raw: expected as u8,
            found_raw: found as u8,
        },
        DecodeError::LimitExceeded => Error::Limit,
        other => panic!("unexpected error {other:?}"),
    });
    assert_eq!(result, model.read_four());
    assert_eq!(state.reader.slice, model.remaining());
    assert_eq!(state.bytes_read as u64, model.charged());
}

#[test]
fn limit_and_overflow() {
    for i in 0..=33 {
        read(&[1, 2, 3, 4, 5], Some(i), 0);
        read(&[1, 2, 3, 4, 5], Some(usize::MAX), usize::MAX - i);
        read(&[1, 2, 3, 4, 5], None, usize::MAX - i);
    }
}

#[test]
fn marker_and_failure_position() {
    for len in 1..=13 {
        for position in 0..4 {
            for tag in u8::MIN..=u8::MAX {
                let mut data = [0; 16];
                data[position] = tag;
                for (k, byte) in data[position + 1..].iter_mut().enumerate() {
                    *byte = (k * 17 + 1) as u8;
                }
                read(&data[..len + position], Some(37), 5);
            }
        }
    }
    read(&[], None, 0);
}
