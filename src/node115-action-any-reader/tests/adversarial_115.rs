use node115_action_any_reader::{
    deserialize_any, CalleeResult, Outcome, ResultKind, VisitorKnob, TARGET_SHA256,
};

const OK_KNOB: VisitorKnob = VisitorKnob {
    result: CalleeResult::Ok,
    remaining: None,
    depth_after: None,
};

const ERR_KNOB: VisitorKnob = VisitorKnob {
    result: CalleeResult::Err,
    remaining: None,
    depth_after: None,
};

#[test]
fn target_sha256_and_empty_eof_contracts() {
    assert_eq!(
        TARGET_SHA256,
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    );
    let out = deserialize_any(&[], None, 8, 0, OK_KNOB);
    assert_eq!(
        out,
        Outcome {
            result: ResultKind::Io {
                kind: 0,
                code: 0x641_ccb0,
            },
            input_position: 0,
            peek_consumed: true,
            depth: 8,
        }
    );
}

#[test]
fn reserved_and_unreachable_markers_route_distinctly() {
    let c1 = deserialize_any(&[0xc1, 0xaa], None, 4, 0, OK_KNOB);
    assert_eq!(c1.result, ResultKind::TypeMismatch(0xc1));
    assert_eq!(c1.input_position, 1);

    // Non-marker peek tags route to UnreachableTag rather than panicking.
    for bad_tag in [0x01u8, 0x7f, 0x81, 0x91, 0xa1, 0xbf, 0xe1, 0xff] {
        let out = deserialize_any(&[], Some((bad_tag, 0x55)), 4, 0, OK_KNOB);
        assert_eq!(out.result, ResultKind::UnreachableTag(bad_tag));
        assert_eq!(out.input_position, 0);
    }
}

#[test]
fn string_and_binary_truncation_utf8_fallback_and_flag_routing() {
    // 2-byte str16 prefix truncated after 1 byte advances position to len and returns STATIC_EOF.
    let trunc_hdr = deserialize_any(&[0xda, 0x00], None, 4, 0, OK_KNOB);
    assert_eq!(
        trunc_hdr.result,
        ResultKind::Io {
            kind: 1,
            code: 0x641_ccb0,
        }
    );
    assert_eq!(trunc_hdr.input_position, 2);

    // Complete 1-byte str8 header with short body returns SIMPLE_EOF without consuming payload.
    let trunc_body = deserialize_any(&[0xd9, 0x05, b'a', b'b'], None, 4, 0, OK_KNOB);
    assert_eq!(
        trunc_body.result,
        ResultKind::Io {
            kind: 1,
            code: 0x0025_0000_0003,
        }
    );
    assert_eq!(trunc_body.input_position, 2);

    // Invalid UTF-8 falls back to visit_bytes on Ok, or surfaces Utf8 diagnostics on Err.
    let bad_utf8 = [0xa4, b'a', b'b', 0xff, b'c'];
    let ok_fallback = deserialize_any(&bad_utf8, None, 4, 0, OK_KNOB);
    assert_eq!(
        ok_fallback.result,
        ResultKind::CalleeOut("visit_bytes", CalleeResult::Ok)
    );
    assert_eq!(ok_fallback.input_position, 5);

    let err_fallback = deserialize_any(&bad_utf8, None, 4, 0, ERR_KNOB);
    assert_eq!(
        err_fallback.result,
        ResultKind::Utf8 {
            valid_up_to: 2,
            error_len: Some(1),
        }
    );

    // Binary flag 0 -> bytes_seq, nonzero -> visit_bytes.
    let bin_seq = deserialize_any(&[0xc4, 0x02, 0xde, 0xad], None, 4, 0, OK_KNOB);
    assert_eq!(
        bin_seq.result,
        ResultKind::CalleeOut("bytes_seq", CalleeResult::Ok)
    );
    let bin_bytes = deserialize_any(&[0xc4, 0x02, 0xde, 0xad], None, 4, 1, OK_KNOB);
    assert_eq!(
        bin_bytes.result,
        ResultKind::CalleeOut("visit_bytes", CalleeResult::Ok)
    );
}

#[test]
fn container_depth_limits_length_mismatch_and_panic_locations() {
    // depth 0 -> PanicSub (map: 0x641_f9f8, seq: 0x641_f9c8)
    assert_eq!(
        deserialize_any(&[0x82], None, 0, 0, OK_KNOB).result,
        ResultKind::PanicSub(0x641_f9f8)
    );
    assert_eq!(
        deserialize_any(&[0x92], None, 0, 0, OK_KNOB).result,
        ResultKind::PanicSub(0x641_f9c8)
    );
    // depth 1 -> DepthLimit with depth decremented to 0
    let dl = deserialize_any(&[0x82], None, 1, 0, OK_KNOB);
    assert_eq!(dl.result, ResultKind::DepthLimit);
    assert_eq!(dl.depth, 0);

    // remaining == 0 restores depth and returns CalleeOut
    let ok = deserialize_any(
        &[0x83],
        None,
        5,
        0,
        VisitorKnob {
            result: CalleeResult::Ok,
            remaining: Some(0),
            depth_after: None,
        },
    );
    assert_eq!(ok.result, ResultKind::CalleeOut("visit_map", CalleeResult::Ok));
    assert_eq!(ok.depth, 5);

    // remaining > 0 and <= length yields LengthMismatch(length - remaining)
    let lm = deserialize_any(
        &[0x95],
        None,
        5,
        0,
        VisitorKnob {
            result: CalleeResult::Ok,
            remaining: Some(2),
            depth_after: None,
        },
    );
    assert_eq!(lm.result, ResultKind::LengthMismatch(3));
    assert_eq!(lm.depth, 5);

    // remaining > length triggers PanicSub at container-specific site
    assert_eq!(
        deserialize_any(
            &[0x82],
            None,
            5,
            0,
            VisitorKnob {
                result: CalleeResult::Ok,
                remaining: Some(3),
                depth_after: None,
            },
        )
        .result,
        ResultKind::PanicSub(0x641_fa10)
    );
    assert_eq!(
        deserialize_any(
            &[0x92],
            None,
            5,
            0,
            VisitorKnob {
                result: CalleeResult::Ok,
                remaining: Some(3),
                depth_after: None,
            },
        )
        .result,
        ResultKind::PanicSub(0x641_f9e0)
    );

    // depth_after == u16::MAX triggers PanicAdd on restore
    assert_eq!(
        deserialize_any(
            &[0x82],
            None,
            5,
            0,
            VisitorKnob {
                result: CalleeResult::Ok,
                remaining: Some(0),
                depth_after: Some(u16::MAX),
            },
        )
        .result,
        ResultKind::PanicAdd(0x641_f9f8)
    );
}

#[test]
fn extension_markers_and_depth_overflow_boundaries() {
    for tag in [0xd4u8, 0xd5, 0xd6, 0xd7, 0xd8] {
        assert_eq!(
            deserialize_any(&[tag], None, 0, 0, OK_KNOB).result,
            ResultKind::PanicSub(0x641_f9b0)
        );
        assert_eq!(
            deserialize_any(&[tag], None, 1, 0, OK_KNOB).result,
            ResultKind::DepthLimit
        );
        assert_eq!(
            deserialize_any(
                &[tag],
                None,
                3,
                0,
                VisitorKnob {
                    result: CalleeResult::Ok,
                    remaining: None,
                    depth_after: Some(u16::MAX),
                },
            )
            .result,
            ResultKind::PanicAdd(0x641_f9b0)
        );
        let ok = deserialize_any(&[tag], None, 3, 0, OK_KNOB);
        assert_eq!(ok.result, ResultKind::CalleeOut("visit_ext", CalleeResult::Ok));
        assert_eq!(ok.depth, 3);
    }
    // Truncated ext16 (0xc8) header
    let trunc_ext = deserialize_any(&[0xc8, 0x01], None, 4, 0, OK_KNOB);
    assert_eq!(
        trunc_ext.result,
        ResultKind::Io {
            kind: 1,
            code: 0x641_ccb0,
        }
    );
    assert_eq!(trunc_ext.input_position, 2);
}

#[test]
fn peek_overrides_input_and_scalar_tags_route_to_any() {
    // Even if input starts with 0xc1 (TypeMismatch), peek (0, 7) routes to "any" without consuming input.
    let out = deserialize_any(&[0xc1, 0xff], Some((0, 7)), 10, 0, OK_KNOB);
    assert_eq!(out.result, ResultKind::CalleeOut("any", CalleeResult::Ok));
    assert_eq!(out.input_position, 0);
    assert!(out.peek_consumed);

    for byte in [0x00u8, 0x7f, 0xc0, 0xc2, 0xc3, 0xca, 0xd3, 0xe0, 0xff] {
        let out = deserialize_any(&[byte], None, 2, 0, ERR_KNOB);
        assert_eq!(out.result, ResultKind::CalleeOut("any", CalleeResult::Err));
        assert_eq!(out.input_position, 1);
    }
}
