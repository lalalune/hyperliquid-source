use bincode_fork::*;
include!("lower.rs");

fn decode(
    input: &[u8],
    limit: Option<usize>,
    charged: usize,
) -> (Result<usize, DecodeError>, usize, usize) {
    let mut state = DecoderImpl {
        config: Configuration { limit },
        reader: SliceReader { slice: input },
        bytes_read: charged,
    };
    let result = lower_index(&mut state);
    (
        result,
        input.len() - state.reader.slice.len(),
        state.bytes_read,
    )
}

#[test]
fn markers_at_fast_boundary() {
    for n in [8, 9] {
        for (tag, found) in [(254, 4), (255, 12)] {
            let (error, used, charged) = decode(&[tag; 9][..n], Some(8), 0);
            assert!(
                matches!(error, Err(DecodeError::InvalidIntegerType { expected, found: f })
                if expected as u8 == 5 && f as u8 == found)
            );
            assert_eq!((used, charged), (usize::from(n == 8), 8));
        }
    }
}

#[test]
fn short_and_nonminimal() {
    for (tag, width) in [(251, 3), (252, 5), (253, 9)] {
        let mut wire = [0; 9];
        wire[..2].copy_from_slice(&[tag, 42]);
        for n in 1..width {
            assert!(matches!(decode(&wire[..n], None, 1),
                (Err(DecodeError::UnexpectedEnd { additional }), 1, 1) if additional == width - n));
        }
        for n in width..=9 {
            assert!(matches!(decode(&wire[..n], None, 1), (Ok(42), w, 1) if w == width));
        }
    }
}

#[test]
fn charge_order() {
    assert!(matches!(
        decode(&[], Some(7), 0),
        (Err(DecodeError::LimitExceeded), 0, 8)
    ));
    assert!(matches!(
        decode(&[], Some(8), 0),
        (Err(DecodeError::UnexpectedEnd { additional: 1 }), 0, 8)
    ));
    let prior = usize::MAX - 7;
    assert!(matches!(decode(&[250; 9], Some(usize::MAX), prior),
        (Err(DecodeError::LimitExceeded), 0, n) if n == prior));
    assert!(matches!(
        decode(&[250; 9], Some(usize::MAX), prior - 1),
        (Ok(250), 1, usize::MAX)
    ));
}
