//! Packet-only safe projection of the ordinary (tag 2) iterator and reply.
//! The two producers are opaque. Addresses are numbers, never dereferenced.
#![forbid(unsafe_code)]

#[derive(Debug, PartialEq)]
struct Segments {
    first: std::ops::Range<u64>,
    second: std::ops::Range<u64>,
    remaining_second: u64,
}

fn segments(cap: u64, base: u64, head: u64, len: u64) -> Option<Segments> {
    // Preconditions for this projection, not target error handling.
    if cap == 1 << 63 || head > cap || len > cap {
        return None;
    }
    let start = if len == 0 || head == cap { 0 } else { head };
    let front = len.min(cap - start);
    let tail = len - front;
    let address = |i: u64| base.checked_add(i.checked_mul(72)?);
    Some(Segments {
        first: address(start)?..address(start + front)?,
        second: base..address(tail)?,
        remaining_second: tail,
    })
}

fn reply(first: [u64; 3], second: [u64; 4], row_key: u64) -> [u64; 8] {
    let mut words = [0; 8];
    words[..3].copy_from_slice(&first);
    words[3..7].copy_from_slice(&second);
    words[7] = row_key;
    words
}

#[test]
fn ring_boundaries() {
    for (head, len, begin, end, tail) in [
        (3, 0, 0, 0, 0),
        (4, 1, 0, 72, 0),
        (1, 3, 72, 288, 0),
        (3, 4, 216, 288, 216),
    ] {
        let s = segments(4, 1024, head, len).unwrap();
        assert_eq!(s.first, 1024 + begin..1024 + end);
        assert_eq!(s.second, 1024..1024 + tail);
        assert_eq!(s.remaining_second, tail / 72);
    }
    assert!(segments(1 << 63, 0, 0, 0).is_none());
    assert!(segments(1, u64::MAX, 0, 1).is_none());
}

#[test]
fn compare_decoded_origins() {
    let expected: Vec<u64> = std::env::var("TARGET_ORIGINS")
        .unwrap()
        .split(',')
        .map(|s| s.parse().unwrap())
        .collect();
    // Origin tokens are producer stack offsets or 0x1000 + row displacement.
    assert_eq!(
        reply([8, 16, 24], [144, 152, 160, 168], 0x1058).as_slice(),
        expected
    );
}
