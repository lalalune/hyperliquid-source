use node115_frame_stream::{DecodeCounts, FrameError, FrameReader, ReadEvent::*, Status};
use node115_lz4_decode::DecodeError;

#[test]
fn short_tail_reports_before_transform_even_on_error() {
    const SIZE: u64 = 4_000_001;
    const MAX: u64 = SIZE + 9;
    const ACTUAL: usize = 3_984_371;
    let mut wire = (SIZE as u32).to_be_bytes().to_vec();
    wire.push(1);
    wire.extend((SIZE as u32).to_le_bytes());
    wire.push(0xf0);
    wire.extend(std::iter::repeat_n(255, (ACTUAL - 15) / 255));
    wire.push(((ACTUAL - 15) % 255) as u8);
    wire.extend(std::iter::repeat_n(b'A', ACTUAL));
    assert_eq!(wire.len(), SIZE as usize + 5);
    wire.push(99);
    for error in [
        None,
        Some(DecodeError::Limit),
        Some(DecodeError::ZeroOffset),
    ] {
        let mut input = wire.clone();
        match error {
            Some(DecodeError::Limit) => {
                input[5..9].copy_from_slice(&((MAX + 1) as u32).to_le_bytes())
            }
            Some(DecodeError::ZeroOffset) => input[9..12].fill(0),
            _ => {}
        }
        let mut reader = FrameReader::new(MAX);
        let mut events = Vec::new();
        let split = 4_000_005;
        let first = reader.feed_with_events(&input[..split], |e| events.push(e));
        assert_eq!(first.status, Status::Pending);
        assert_eq!(first.consumed, split);
        assert_eq!(
            events,
            [Progress {
                completed: 4_000_000,
                total: SIZE
            }]
        );
        assert_eq!(reader.decode_counts(), DecodeCounts::default());
        events.clear();
        let last = reader.feed_with_events(&input[split..], |e| events.push(e));
        assert_eq!(last.consumed, 1);
        let mut expected = vec![
            Progress {
                completed: SIZE,
                total: SIZE,
            },
            DecodeStart {
                encoded_bytes: SIZE,
                maximum: MAX,
            },
        ];
        if let Some(err) = error {
            assert_eq!(last.status, Status::Failed(FrameError::Decode(err)));
            assert_eq!(reader.decode_counts(), DecodeCounts::default());
        } else {
            assert_eq!(last.status, Status::Complete(vec![b'A'; ACTUAL]));
            let counts = DecodeCounts {
                decoded_bytes: ACTUAL as u64,
                encoded_bytes: SIZE,
                operations: 1,
            };
            expected.push(Decoded(counts));
            assert_eq!(reader.decode_counts(), counts);
        }
        assert_eq!(events, expected);
        reader.feed_with_events(&[], |_| panic!("duplicate terminal event"));
    }
}
