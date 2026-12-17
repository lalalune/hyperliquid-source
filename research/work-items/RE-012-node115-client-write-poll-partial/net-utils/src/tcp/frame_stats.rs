//! In-memory controls for the two calls through #115 slot 0x64e7798.
use super::*;
use node115_lz4_decode::DecodeError as BlockError;

fn receive(wire: &mut &[u8], limit: u64, stats: &mut Lz4Stats) -> Result<Vec<u8>, TcpError> {
    read_frame_with(limit, limit, Some(stats), |buf| wire.read_exact(buf)).map(|x| x.0)
}

#[test]
fn plain_frames_skip_codec_counts_in_both_directions() {
    let mut stats = Lz4Stats::new();
    for (n, port) in [(0, 4000), (1024, 4000), (1025, 3998), (1025, 3999)] {
        let mut wire = Vec::new();
        let input = vec![7; n];
        assert_eq!(
            write_frame_with(&mut wire, &input, port, Some(&mut stats)).unwrap(),
            (n + 5, false)
        );
        wire[4] = 2; // Only exactly one enters the decoder.
        let mut cursor = wire.as_slice();
        assert_eq!(receive(&mut cursor, n as u64, &mut stats).unwrap(), input);
        assert!(cursor.is_empty());
        assert_eq!(stats.inbound, stats.outbound);
        assert_eq!(stats.inbound.raw_bytes, 0);
        assert_eq!(stats.inbound.wire_bytes, 0);
        assert_eq!(stats.inbound.compressed_frames, 0);
    }
    assert_eq!(stats.inbound.frames, 4);
}

#[test]
fn exact_limit_counts_actual_output_and_inner_prefix() {
    let mut stats = Lz4Stats::new();
    // Five-byte body, capacity zero, terminal token. The next block
    // declares capacity six but produces just one literal.
    let mut wire = &[
        0, 0, 0, 5, 1, 0, 0, 0, 0, 0, 0, 0, 0, 6, 1, 6, 0, 0, 0, 0x10, 42,
    ][..];
    assert!(receive(&mut wire, 5, &mut stats).unwrap().is_empty());
    assert_eq!(stats.inbound.wire_bytes, 5);
    assert_eq!(stats.inbound.raw_bytes, 0);
    assert_eq!(receive(&mut wire, 6, &mut stats).unwrap(), [42]);
    assert!(wire.is_empty());
    assert_eq!(
        stats.inbound,
        Lz4DirectionCounters {
            frames: 2,
            compressed_frames: 2,
            raw_bytes: 1,
            wire_bytes: 11,
        }
    );
    assert_eq!(stats.outbound, Default::default());
}

#[test]
fn rejected_lengths_and_empty_compressed_body_do_not_report() {
    let mut stats = Lz4Stats::new();
    stats.record(Direction::In, 17, 9, true);
    let before = stats.inbound;
    let mut wire = &[0, 0, 0, 1, 1, 42][..];
    assert!(matches!(
        receive(&mut wire, 0, &mut stats),
        Err(TcpError::OverLimit {
            payload_len: 1,
            maximum: 0
        })
    ));
    assert_eq!(wire, [42]);
    let mut wire = &[0, 0, 0, 0, 1, 0, 0, 0, 5, 1, 6, 0, 0, 0, 0][..];
    for (limit, expected) in [(0, BlockError::Header), (5, BlockError::Limit)] {
        assert!(
            matches!(receive(&mut wire, limit, &mut stats), Err(TcpError::Lz4(Lz4Error::Decode(e))) if e == expected)
        );
        assert_eq!(stats.inbound, before);
    }
    assert!(wire.is_empty());
}

#[test]
fn compressed_write_counts_body_even_when_io_fails() {
    let mut stats = Lz4Stats::new();
    let input = [7; 1025];
    let mut wire = Vec::new();
    let (written, flag) = write_frame_with(&mut wire, &input, 4000, Some(&mut stats)).unwrap();
    assert!(flag);
    let body = u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
    assert_eq!(written, body + 5);
    assert_eq!(stats.outbound.wire_bytes, body as u64);
    let mut full = &mut [][..];
    assert!(
        matches!(write_frame_with(&mut full, &input, 4000, Some(&mut stats)), Err(TcpError::Write(e)) if e.kind() == io::ErrorKind::WriteZero)
    );
    assert_eq!(stats.outbound.raw_bytes, 2050);
    assert_eq!(stats.outbound.wire_bytes, 2 * body as u64);
    assert_eq!(stats.outbound.compressed_frames, 2);
    assert_eq!(stats.outbound.frames, 1);
    assert_eq!(stats.inbound, Default::default());
}

#[test]
fn block_counters_wrap_independently() {
    let mut stats = Lz4Stats::new();
    stats.inbound.raw_bytes = u64::MAX;
    stats.inbound.wire_bytes = u64::MAX - 4;
    stats.inbound.compressed_frames = u64::MAX;
    let mut wire = &[0, 0, 0, 6, 1, 1, 0, 0, 0, 0x10, 42][..];
    assert_eq!(receive(&mut wire, 6, &mut stats).unwrap(), [42]);
    assert_eq!(stats.inbound.raw_bytes, 0);
    assert_eq!(stats.inbound.wire_bytes, 1);
    assert_eq!(stats.inbound.compressed_frames, 0);
}
