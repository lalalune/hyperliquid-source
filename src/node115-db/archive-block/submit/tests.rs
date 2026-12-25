use super::*;
use std::cell::Cell;

// The comparison in RE-009-i3910-native-archive reads these submissions
// against the interpreter's unmodified key and value records.
#[test]
fn archive_batch_trace() {
    let mut attempts = 0;
    let mut failures = 0;
    let mut events = 0;
    let mut run = |height: u64, count: u16, fail: u32, message: &[u8]| {
        let hashes = (0..count).map(|i| {
            let mut h = std::array::from_fn(|j| j.saturating_sub(2) as u8);
            h[..2].copy_from_slice(&i.to_be_bytes());
            B256::from(h)
        });
        let submitted = Cell::new(0);
        let encoded = Cell::new(false);
        let total = usize::from(count) + 2;
        submit_rows(
            height,
            B256::from(std::array::from_fn(|i| i as u8)),
            hashes,
            || {
                assert_eq!(submitted.get(), total - 1);
                encoded.set(true);
                Ok::<_, ()>(b"fixture".to_vec())
            },
            |key, value| {
                use alloy_primitives::hex;
                let index = submitted.get();
                assert_eq!(encoded.get(), index == total - 1);
                let err = index < 5 && fail & (1 << index) != 0;
                match index {
                    0 => {
                        assert_eq!(&key[..2], b"En");
                        assert_eq!(rmp_serde::from_slice::<u64>(&value).unwrap(), height);
                    }
                    n if n == total - 1 => {
                        assert_eq!(&key[..2], b"Eb");
                        assert_eq!(&key[2..], height.to_be_bytes());
                        assert_eq!(value, b"fixture");
                    }
                    n => {
                        assert_eq!(&key[..2], b"Et");
                        assert_eq!(&key[2..4], ((n - 1) as u16).to_be_bytes());
                        assert_eq!(
                            rmp_serde::from_slice::<(u64, u64)>(&value).unwrap(),
                            (height, (n - 1) as u64)
                        );
                    }
                }
                println!(
                    "batch {events} {index} {} {} {} {}",
                    hex::encode(key),
                    hex::encode(value),
                    u8::from(err),
                    hex::encode(message)
                );
                submitted.set(index + 1);
                attempts += 1;
                if err {
                    failures += 1;
                    Err(String::from_utf8_lossy(message).into_owned())
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(submitted.get(), total);
        events += 1;
    };
    for height in [
        0,
        1,
        127,
        128,
        255,
        256,
        65535,
        65536,
        4294967295,
        4294967296,
        u64::MAX,
    ] {
        run(height, 0, 0, b"");
        run(height, 5, 0, b"");
    }
    run(u64::MAX, 257, 0, b"");
    for failures in 0..32 {
        for message in [&b""[..], b"write failed", b"bad\xfferror"] {
            run(0x123456789abcdef0, 3, failures, message);
        }
    }
    assert_eq!((events, attempts, failures), (119, 838, 240));
}

#[test]
fn failed_block_encoding_still_submits_an_empty_value() {
    let mut attempts = Vec::new();
    submit_rows(
        128,
        B256::ZERO,
        [B256::ZERO, B256::ZERO],
        || Err(()),
        |key, value| {
            attempts.push((key, value));
            Err(())
        },
    );
    assert_eq!(attempts.len(), 4);
    assert_eq!(attempts[0].1, [0xcc, 128]);
    assert_eq!(attempts[1].0, attempts[2].0);
    assert_eq!(attempts[1].1, [0x92, 0xcc, 128, 0]);
    assert_eq!(attempts[2].1, [0x92, 0xcc, 128, 1]);
    assert_eq!(attempts[3].0, *b"Eb\0\0\0\0\0\0\0\x80");
    assert!(attempts[3].1.is_empty());
}
