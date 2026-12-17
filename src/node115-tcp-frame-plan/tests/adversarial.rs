//! Adversarial #3911 boundary tests for node115-tcp-frame-plan.

use node115_tcp_frame_plan::{CHUNK_BYTES, Header, OverLimit, Plan, admit, decode_header, next_chunk};

#[test]
fn non_one_flags_all_select_plain_path_and_max_u32_admits_at_exact_limit() {
    for flag in 0u8..=255 {
        let header = decode_header(&[0xFF, 0xFF, 0xFF, 0xFF, flag]);
        assert_eq!(header.payload_len, u32::MAX);
        assert_eq!(header.flag, flag);

        assert_eq!(admit(header, u64::from(u32::MAX) - 1), Err(OverLimit));
        assert_eq!(
            admit(header, u64::from(u32::MAX)),
            Ok(Plan {
                payload_len: u32::MAX,
                decompress_after_read: flag == 1,
            })
        );
    }
}

#[test]
fn chunk_boundaries_around_four_million_bytes() {
    assert_eq!(CHUNK_BYTES, 4_000_000);
    assert_eq!(next_chunk(0, 0), None);
    assert_eq!(next_chunk(3_999_999, 0), Some((0, 3_999_999)));
    assert_eq!(next_chunk(4_000_000, 0), Some((0, 4_000_000)));
    assert_eq!(next_chunk(4_000_000, 4_000_000), None);
    assert_eq!(next_chunk(4_000_001, 0), Some((0, 4_000_000)));
    assert_eq!(next_chunk(4_000_001, 4_000_000), Some((4_000_000, 4_000_001)));
    assert_eq!(next_chunk(4_000_001, 4_000_001), None);
}

#[test]
fn u32_max_chunk_walk_terminates_without_overflow() {
    let mut completed = 0u64;
    let mut chunks = 0u64;
    while let Some((start, end)) = next_chunk(u32::MAX, completed) {
        assert_eq!(start, completed);
        assert!(end > start);
        assert!(end - start <= CHUNK_BYTES);
        completed = end;
        chunks += 1;
    }
    assert_eq!(completed, u64::from(u32::MAX));
    assert_eq!(chunks, (u64::from(u32::MAX) + CHUNK_BYTES - 1) / CHUNK_BYTES);
    assert_eq!(next_chunk(u32::MAX, u64::from(u32::MAX) + 1), None);
}

#[test]
fn zero_payload_with_nonzero_maximum_and_flag_one() {
    let h = Header {
        payload_len: 0,
        flag: 1,
    };
    assert_eq!(
        admit(h, u64::MAX),
        Ok(Plan {
            payload_len: 0,
            decompress_after_read: true,
        })
    );
}
