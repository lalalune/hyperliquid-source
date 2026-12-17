use node115_frame_stream::{DecodeCounts, FrameReader, Status};

#[test]
fn every_split_counts_actual_output_once_and_only_after_success() {
    // Announced capacity 6, two actual literals, seven encoded bytes.
    let wire = [0, 0, 0, 7, 1, 6, 0, 0, 0, 0x20, 65, 66, 99];
    for split in 0..12 {
        let mut reader = FrameReader::new(7);
        assert_eq!(reader.feed(&wire[..split]).status, Status::Pending);
        assert_eq!(reader.decode_counts(), DecodeCounts::default());
        let result = reader.feed(&wire[split..]);
        assert_eq!(result.consumed, 12 - split);
        assert_eq!(result.status, Status::Complete(b"AB".to_vec()));
        reader.feed(&[]);
        reader.eof();
        assert_eq!(reader.requested_bytes(), 12);
        assert_eq!(
            reader.decode_counts(),
            DecodeCounts {
                decoded_bytes: 2,
                encoded_bytes: 7,
                operations: 1,
            }
        );
    }
}

#[test]
fn empty_success_is_an_operation_but_plain_and_failed_reads_are_not() {
    let mut reader = FrameReader::new(5);
    assert_eq!(
        reader.feed(&[0, 0, 0, 5, 1, 0, 0, 0, 0, 0]).status,
        Status::Complete(vec![])
    );
    assert_eq!(
        reader.decode_counts(),
        DecodeCounts {
            decoded_bytes: 0,
            encoded_bytes: 5,
            operations: 1,
        }
    );
    for wire in [
        &[0, 0, 0, 1, 0, 42][..],
        &[0, 0, 0, 5, 1, 0],
        &[0, 0, 0, 6, 1],
        &[0, 0, 0, 5, 1, 6, 0, 0, 0, 0],
        &[0, 0, 0, 5, 1, 1, 0, 0, 0, 0x10],
    ] {
        let mut reader = FrameReader::new(5);
        reader.feed(wire);
        reader.eof();
        assert_eq!(reader.decode_counts(), DecodeCounts::default());
    }
}
