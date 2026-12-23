use node115_action_any_reader::{
    deserialize_any, deserialize_any_with_numbers, CalleeResult::Err, Number::*, ResultKind,
    VisitorKnob,
};

const KNOB: VisitorKnob = VisitorKnob {
    result: Err,
    remaining: None,
    depth_after: Some(0),
};

#[test]
fn numeric_payload_and_every_short_prefix() {
    let body = [0xff, 0x81, 2, 3, 4, 5, 6, 7, 0xc1];
    for (tag, width, value) in [
        (0xca, 4, F32Bits(0xff810203)),
        (0xcb, 8, F64Bits(0xff81020304050607)),
        (0xcc, 1, U8(255)),
        (0xcd, 2, U16(0xff81)),
        (0xce, 4, U32(0xff810203)),
        (0xcf, 8, U64(0xff81020304050607)),
        (0xd0, 1, I8(-1)),
        (0xd1, 2, I16(-127)),
        (0xd2, 4, I32(-0x7efdfd)),
        (0xd3, 8, I64(-0x7efdfcfbfaf9f9)),
    ] {
        for peek in [None, Some((tag, 0x55))] {
            let mut wire = vec![];
            if peek.is_none() {
                wire.push(tag);
            }
            let start = wire.len();
            wire.extend(body);
            for n in 0..=width + 1 {
                let (out, number) =
                    deserialize_any_with_numbers(&wire[..start + n], peek, 7, 1, KNOB);
                assert_eq!(out.input_position, start + n.min(width));
                assert_eq!(out.depth, 7);
                assert!(out.peek_consumed);
                if n < width {
                    assert_eq!(number, None);
                    assert_eq!(
                        out.result,
                        ResultKind::Io {
                            kind: 1,
                            code: 0x64622f0
                        }
                    );
                } else {
                    assert_eq!(number, Some(value));
                    assert_eq!(out.result, ResultKind::CalleeOut("any", Err));
                }
            }
        }
    }
}

#[test]
fn other_markers_keep_the_original_boundary() {
    for tag in 0..=255 {
        if !(0xca..=0xd3).contains(&tag) {
            let bytes = [tag, 0, 0, 0, 0];
            assert_eq!(
                deserialize_any_with_numbers(&bytes, None, 3, 0, KNOB),
                (deserialize_any(&bytes, None, 3, 0, KNOB), None)
            );
        }
    }
}
