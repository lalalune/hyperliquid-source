use node115_oracle_named_admission::{
    project_payload, project_tagged_action, Counts, ProjectionError,
};

fn put(buf: &mut [u8], offset: usize, value: u64) {
    buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn trailing_bytes_beyond_0x70_payload_and_0x78_action_are_ignored() {
    let mut action = vec![0x5au8; 0x100];
    put(&mut action, 0, 0x9e);
    put(&mut action, 8 + 0x18, 11);
    put(&mut action, 8 + 0x38, 22);
    put(&mut action, 8 + 0x40, 0);
    put(&mut action, 8 + 0x50, 33);
    put(&mut action, 8 + 0x58, u64::MAX);
    put(&mut action, 8 + 0x68, 44);

    let expected = Counts {
        oracle_pxs: 11,
        external_perp_pxs: 22,
        usdt_usdc_px: Some(33),
        native_px: Some(44),
    };
    assert_eq!(project_tagged_action(&action), Ok(expected));
    assert_eq!(project_payload(&action[8..]), Ok(expected));
}

#[test]
fn optional_sentinel_exact_neighbors_for_both_optional_lanes() {
    let sentinel = 1u64 << 63;
    for (disc_off, len_off, is_usdt) in [(0x40usize, 0x50usize, true), (0x58, 0x68, false)] {
        for disc in [0u64, 1, sentinel - 1, sentinel, sentinel + 1, u64::MAX] {
            let mut payload = [0u8; 0x70];
            put(&mut payload, disc_off, disc);
            put(&mut payload, len_off, 777);
            let counts = project_payload(&payload).unwrap();
            let got = if is_usdt {
                counts.usdt_usdc_px
            } else {
                counts.native_px
            };
            if disc == sentinel {
                assert_eq!(got, None, "disc={disc:#x}");
            } else {
                assert_eq!(got, Some(777), "disc={disc:#x}");
            }
        }
    }
}

#[test]
fn payload_truncation_checks_every_length_below_0x70() {
    let buf = [0u8; 0x70];
    for len in 0..0x70 {
        assert_eq!(project_payload(&buf[..len]), Err(ProjectionError::Truncated));
    }
    assert!(project_payload(&buf).is_ok());
}

#[test]
fn tagged_action_short_header_returns_truncated_before_wrong_tag() {
    for len in 0..8 {
        let buf = vec![0u8; len];
        assert_eq!(
            project_tagged_action(&buf),
            Err(ProjectionError::Truncated),
            "len={len}"
        );
    }
    // Wrong tag with 8+ bytes returns WrongTag even if payload is truncated
    for bad_tag in [0u64, 0x9d, 0x9f, 0x9e | (1u64 << 32), u64::MAX] {
        let mut buf = [0u8; 8];
        put(&mut buf, 0, bad_tag);
        assert_eq!(project_tagged_action(&buf), Err(ProjectionError::WrongTag));
    }
}
