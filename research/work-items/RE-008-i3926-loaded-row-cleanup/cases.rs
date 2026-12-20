//! Synthetic element records exercise the actual generic reader and Rust drop glue.
use super::*;
use bincode_fork::Decode;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::panic::catch_unwind;
use std::sync::{Arc, Weak};

thread_local! {
    static OBSERVED: RefCell<Vec<Weak<Vec<u8>>>> = const { RefCell::new(Vec::new()) };
}

fn row(byte: u8) -> Loaded {
    let buffer = Arc::new(vec![byte]);
    OBSERVED.with(|owners| owners.borrow_mut().push(Arc::downgrade(&buffer)));
    Loaded {
        header: Header {
            transactions: vec![[byte; 32]],
            parent: Parent::Qc(Qc {
                signatures: L1Map::Small(VecDeque::new()),
                rounds: [0; 5],
                block: [0; 32],
            }),
            fixed: [0; 13],
        },
        buffers: vec![buffer],
    }
}

fn read(d: &mut DecoderImpl<SliceReader<'_>, Configuration>) -> Result<Loaded, DecodeError> {
    match u8::decode(d)? {
        254 => panic!("callback control"),
        255 => Err(DecodeError::Other("callback error")),
        byte => Ok(row(byte)),
    }
}

fn decoder(bytes: &[u8], limit: Option<usize>) -> DecoderImpl<SliceReader<'_>, Configuration> {
    DecoderImpl {
        reader: SliceReader { slice: bytes },
        config: Configuration { limit },
        bytes_read: 0,
    }
}

fn reset() {
    OBSERVED.with(|owners| owners.borrow_mut().clear());
}

fn counts(n: usize, expected: usize) {
    OBSERVED.with(|owners| {
        let owners = owners.borrow();
        assert_eq!(owners.len(), n);
        assert!(owners.iter().all(|w| w.strong_count() == expected));
    });
}

#[test]
fn transfer_and_initial_capacity_boundary() {
    for n in [0usize, 1, 2621, 2622] {
        reset();
        let mut bytes = if n < 251 {
            vec![n as u8]
        } else {
            let [lo, hi] = (n as u16).to_le_bytes();
            vec![251, lo, hi]
        };
        bytes.extend(std::iter::repeat_n(7, n));
        bytes.push(99);
        let mut d = decoder(&bytes, Some(8 + 400 * n));
        let rows = decode_vec_with(&mut d, read).unwrap();
        assert_eq!(rows.len(), n);
        assert_eq!(d.bytes_read, 8 + n);
        assert_eq!(d.reader.slice, [99]);
        if n == 2622 {
            assert!(rows.capacity() > n);
        }
        counts(n, 1);
        drop(rows);
        counts(n, 0);
    }
}

#[test]
fn earlier_elements_only() {
    reset();
    let mut d = decoder(&[3, 5, 6, 255, 7], Some(1208));
    assert!(matches!(
        decode_vec_with(&mut d, read),
        Err(DecodeError::Other("callback error"))
    ));
    assert_eq!((d.reader.slice, d.bytes_read), (&[7][..], 11));
    counts(2, 0);
    reset();
    let mut d = decoder(&[2, 5], None);
    assert!(matches!(
        decode_vec_with(&mut d, read),
        Err(DecodeError::UnexpectedEnd { .. })
    ));
    counts(1, 0);
    reset();
    let error = catch_unwind(|| {
        let mut d = decoder(&[3, 1, 2, 254], None);
        let _ = decode_vec_with(&mut d, read);
    });
    assert!(error.is_err());
    counts(2, 0);
}

#[test]
fn limits_reject_before_callback() {
    reset();
    let mut d = decoder(&[2, 7, 8], Some(807));
    assert!(matches!(
        decode_vec_with(&mut d, read),
        Err(DecodeError::LimitExceeded)
    ));
    assert_eq!(d.reader.slice, [7, 8]);
    let mut huge = vec![253];
    huge.extend(u64::MAX.to_le_bytes());
    let mut d = decoder(&huge, Some(usize::MAX));
    assert!(matches!(
        decode_vec_with(&mut d, read),
        Err(DecodeError::LimitExceeded)
    ));
    assert_eq!(d.bytes_read, 8);
    counts(0, 0);
}

#[test]
fn capacity_overflow_with_pending_value() {
    // A checked capacity overflow, without requesting a huge allocation.
    // Only the local Rust ownership paths run here.
    reset();
    let result = catch_unwind(|| {
        let mut rows = vec![row(1)];
        let pending = row(2);
        rows.reserve(usize::MAX);
        rows.push(pending);
    });
    assert!(result.is_err());
    counts(2, 0);
}
