use super::{
    fixtures::{exchange, serializer, Call, Call::*},
    target::serialize,
    *,
};
use std::mem::{offset_of, size_of};

#[test]
fn serializer_and_result_layout() {
    assert_eq!(offset_of!(Serializer, named), 11);
    assert_eq!(size_of::<Serializer>(), 16);
    assert_eq!(size_of::<Result<[u8; 2], WriteError>>(), 16);
    assert_eq!(size_of::<Result<(), WriteError>>(), 16);
    assert_eq!(size_of::<Status>(), 24);
}

#[test]
fn exchange_projection_layout() {
    assert_eq!(size_of::<Exchange>(), 0xba0);
    assert_eq!(offset_of!(Exchange, ctx), 0);
    assert_eq!(offset_of!(Exchange, scl), 0x80);
    assert_eq!(offset_of!(Exchange, blp), 0x670);
    assert_eq!(offset_of!(Exchange, cls), 0x7c0);
    assert_eq!(offset_of!(Exchange, ftr), 0x7d8);
    assert_eq!(offset_of!(Exchange, ust), 0x968);
    assert_eq!(offset_of!(Exchange, uac), 0x9b0);
    assert_eq!(offset_of!(Exchange, ua_r), 0x9f8);
    assert_eq!(offset_of!(Exchange, vlt), 0xa18);
    assert_eq!(offset_of!(Exchange, msc), 0xa38);
    assert_eq!(offset_of!(Exchange, ctr), 0xa78);
    assert_eq!(offset_of!(Exchange, qus), 0xb78);
    assert_eq!(offset_of!(Exchange, pmu), 0xb90);
    assert_eq!(offset_of!(Exchange, pdl), 0xb98);
    assert_eq!(offset_of!(Exchange, hcm), 0xb99);
    assert_eq!(offset_of!(Exchange, chn), 0xb9a);
}

fn expected(x: &Exchange, named: bool) -> Vec<Call> {
    let base = x as *const Exchange as usize;
    let mut calls = vec![if named { Map(17) } else { Array(17) }];
    for (name, offset) in [
        ("ctx", 0),
        ("cls", 0x7c0),
        ("scl", 0x80),
        ("ftr", 0x7d8),
        ("ust", 0x968),
    ] {
        if named {
            calls.push(Key(name.into()));
        }
        calls.push(if name == "cls" {
            Clearing("Clearinghouses".into(), base + offset)
        } else {
            Ref(name, base + offset)
        });
    }
    calls.extend([
        Scalar("chn", 3),
        Scalar("pdl", 1),
        Ref("ua_r", base + 0x9f8),
        Ref("blp", base + 0x670),
        Ref("qus", base + 0xb78),
        Ref("ctr", base + 0xa78),
        Ref("uac", base + 0x9b0),
        Ref("vlt", base + 0xa18),
        Scalar("hcm", 2),
        Scalar("pmu", 0xfedc_ba98_7654_3210),
        Ref("msc", base + 0xa38),
        Aux,
    ]);
    calls
}

#[test]
fn named_map_keys_and_arguments() {
    let x = exchange();
    let mut s = serializer(true);
    assert_eq!(serialize(&x, &mut s), Ok(()));
    assert_eq!(s.writer.calls, expected(&x, true));
}

#[test]
fn compact_array_values_only() {
    let x = exchange();
    let mut s = serializer(false);
    assert_eq!(serialize(&x, &mut s), Ok(()));
    assert_eq!(s.writer.calls, expected(&x, false));
}

#[test]
fn map_header_marker_failure() {
    let mut s = serializer(true);
    s.writer.fail_at = Some(0);
    assert_eq!(
        serialize(&exchange(), &mut s),
        Err(Error::Write(WriteError::Marker(u64::MAX)))
    );
    assert_eq!(s.writer.calls, [Map(17)]);
}

#[test]
fn array_header_data_failure() {
    let mut s = serializer(false);
    s.writer.fail_at = Some(0);
    assert_eq!(
        serialize(&exchange(), &mut s),
        Err(Error::Write(WriteError::Data(0x1234)))
    );
    assert_eq!(s.writer.calls, [Array(17)]);
}

#[test]
fn each_key_failure_skips_its_value() {
    let x = exchange();
    let calls = expected(&x, true);
    for i in [1, 3, 5, 7, 9] {
        let mut s = serializer(true);
        s.writer.fail_at = Some(i);
        let error = WriteError::Data(i as u64 + 1);
        assert_eq!(serialize(&x, &mut s), Err(Error::Write(error)));
        assert_eq!(s.writer.calls, calls[..=i]);
    }
}

fn check_failures(named: bool, indices: impl IntoIterator<Item = usize>) {
    let x = exchange();
    let calls = expected(&x, named);
    for i in indices {
        let mut s = serializer(named);
        s.writer.fail_at = Some(i);
        let error = Error::Message(format!("field {}", i + 1));
        assert_eq!(serialize(&x, &mut s), Err(error));
        assert_eq!(s.writer.calls, calls[..=i]);
    }
}

#[test]
fn named_value_failure_stops_before_next_key() {
    check_failures(true, [2, 4, 6, 8, 10]);
}

#[test]
fn array_value_failure_stops_before_next_value() {
    check_failures(false, 1..=5);
}

#[test]
fn each_outlined_failure_preserves_owned_payload() {
    check_failures(true, 11..22);
    check_failures(false, 6..17);
}

#[test]
fn final_aux_failure_overrides_previous_successes() {
    check_failures(true, [22]);
    check_failures(false, [17]);
}

#[test]
fn format_reloaded_after_header_and_each_inline_value() {
    let x = exchange();
    let mut s = serializer(false);
    // Turn keys on for ctx, off for cls, on for scl, off for ftr and on for ust.
    s.writer.toggle_after = vec![0, 2, 3, 5, 6];
    assert_eq!(serialize(&x, &mut s), Ok(()));
    let mut calls = expected(&x, true);
    calls[0] = Array(17);
    calls.remove(7);
    calls.remove(3);
    assert_eq!(s.writer.calls, calls);
}
