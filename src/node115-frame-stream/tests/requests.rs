use node115_frame_stream::{FrameError, FrameReader, Status};

#[test]
fn exact_read_survives_fragmentation() {
    let mut reader = FrameReader::new(8_000_003);
    assert_eq!(reader.requested_bytes(), 0);
    for fragment in [&[][..], &[0, 0x7a], &[0x12, 3]] {
        assert_eq!(reader.feed(fragment).status, Status::Pending);
        assert_eq!(reader.requested_bytes(), 5);
    }
    let data = vec![42; 8_000_003];
    let mut cursor = 0;
    reader.feed(&[0]);
    for (end, requested) in [
        (0, 4_000_005),
        (17, 4_000_005),
        (3_999_999, 4_000_005),
        (4_000_000, 8_000_005),
        (7_999_999, 8_000_005),
        (8_000_002, 8_000_008),
    ] {
        let result = reader.feed(&data[cursor..end]);
        assert_eq!(result.consumed, end - cursor);
        assert_eq!(result.status, Status::Pending);
        assert_eq!(reader.requested_bytes(), requested);
        cursor = end;
    }
    let result = reader.feed(&[42, 1, 2]);
    assert_eq!(result.consumed, 1);
    assert_eq!(result.status, Status::Complete(data));
    assert_eq!(reader.requested_bytes(), 8_000_008);
}

#[test]
fn failure_keeps_only_started_requests() {
    for (wire, expected) in [
        (&[][..], 5),
        (&[0, 0, 0, 9, 0], 5),
        (&[0, 0, 0, 8, 0, 1], 13),
        (&[0, 0, 0, 1, 1, 0], 6),
    ] {
        let mut reader = FrameReader::new(8);
        if !wire.is_empty() {
            reader.feed(wire);
        }
        reader.eof();
        assert_eq!(reader.requested_bytes(), expected);
        assert_eq!(
            reader.feed(&[0]).status,
            Status::Failed(FrameError::AlreadyTerminal)
        );
        assert_eq!(reader.requested_bytes(), expected);
    }
}
