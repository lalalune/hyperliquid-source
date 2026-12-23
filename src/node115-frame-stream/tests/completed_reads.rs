use node115_frame_stream::{DecodeCounts, FrameError, FrameReader, Status};
use node115_lz4_decode::DecodeError;

#[test]
fn reports_completed_wire_reads_including_a_short_tail() {
    for (length, expected) in [
        (3_999_999u32, &[][..]),
        (4_000_000, &[4_000_000]),
        (8_000_001, &[4_000_000, 8_000_000, 8_000_001]),
    ] {
        let mut reader = FrameReader::new(length.into());
        let mut wire = length.to_be_bytes().to_vec();
        wire.resize(length as usize + 5, 0);
        wire.push(99);
        let mut events = Vec::new();
        let result = reader.feed_with_progress(&wire, |done, total| {
            assert_eq!(total, u64::from(length));
            events.push(done);
        });
        assert_eq!(result.consumed, wire.len() - 1);
        assert!(matches!(result.status, Status::Complete(v) if v.len() == length as usize));
        println!("wire={length} progress={events:?}");
        assert_eq!(events, expected);
    }
}

#[test]
fn partial_reads_do_not_report_and_decode_failure_keeps_wire_progress() {
    let mut reader = FrameReader::new(4_000_002);
    let mut events = Vec::new();
    let mut feed = |bytes: &[u8]| {
        reader
            .feed_with_progress(bytes, |done, total| events.push((done, total)))
            .status
    };
    // Capacity exceeds the limit. The transform must wait for the short tail.
    assert_eq!(
        feed(&[0, 0x3d, 9, 2, 1, 255, 255, 255, 255]),
        Status::Pending
    );
    assert_eq!(feed(&vec![0; 3_999_995]), Status::Pending);
    assert_eq!(feed(&[0, 0]), Status::Pending);
    assert_eq!(feed(&[]), Status::Pending);
    assert_eq!(
        feed(&[0]),
        Status::Failed(FrameError::Decode(DecodeError::Limit))
    );
    assert_eq!(feed(&[0]), Status::Failed(FrameError::AlreadyTerminal));
    assert_eq!(events, [(4_000_000, 4_000_002), (4_000_002, 4_000_002)]);
    assert_eq!(reader.decode_counts(), DecodeCounts::default());
}

#[test]
fn eof_in_tail_preserves_only_the_completed_read() {
    let mut reader = FrameReader::new(4_000_002);
    reader.feed(&[0, 0x3d, 9, 2, 0]);
    let mut events = Vec::new();
    for (size, count) in [(3_999_999, 0), (1, 1), (1, 1)] {
        let result = reader.feed_with_progress(&vec![0; size], |done, total| {
            events.push((done, total));
        });
        assert_eq!(result.status, Status::Pending);
        assert_eq!(events.len(), count);
    }
    assert_eq!(reader.eof().status, Status::Failed(FrameError::EarlyEof));
    assert_eq!(events, [(4_000_000, 4_000_002)]);
}
