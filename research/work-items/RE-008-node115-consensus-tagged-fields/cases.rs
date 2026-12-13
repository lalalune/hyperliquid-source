//! Link the same rlib used for the whole-function comparisons.
use serde::ser::SerializeSeq;
use serde::Serializer;
use serde_json::Serializer as Json;
use tags::*;

macro_rules! render {
    ($writer:ident, $choice:expr) => {{
        let mut out = Vec::with_capacity(1);
        $writer(&$choice, &mut Json::pretty(&mut out)).unwrap();
        String::from_utf8(out).unwrap()
    }};
}

#[test]
fn absent_values_have_no_object_wrapper() {
    assert_eq!(render!(choice_unit, Choice::N), r#""N""#);
    assert_eq!(render!(choice_data, Choice::N), r#""N""#);
    assert_eq!(render!(choice_digest, Choice::N), r#""N""#);
    assert_eq!(render!(choice_niche, Choice::N), r#""N""#);
}

#[test]
fn explicit_unit_and_fixed_width_zero() {
    assert_eq!(render!(choice_unit, Choice::Q(())), "{\n  \"Q\": null\n}");
    let digest = render!(choice_digest, Choice::Q(Bytes32([0; 32])));
    assert_eq!(digest, format!("{{\n  \"Q\": \"0x{}\"\n}}", "0".repeat(64)));
}

#[test]
fn two_payload_adapters() {
    // This checks the outer serializer with example payloads, not the inner node types.
    let nums = [u64::MAX; 11];
    let expected = serde_json::to_string_pretty(&serde_json::json!({"Q": nums})).unwrap();
    assert_eq!(render!(choice_data, Choice::Q(Aligned(nums))), expected);
    for tag in [Endpoint::Low, Endpoint::High] {
        let value = Embedded { tag, data: nums };
        assert_eq!(render!(choice_niche, Choice::Q(value)), expected);
    }
}

#[test]
fn digest_retains_leading_zeroes_and_byte_order() {
    for n in 0..=255u8 {
        let bytes = std::array::from_fn(|i| n.wrapping_add(i as u8));
        let text = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let expected = format!("{{\n  \"Q\": \"0x{text}\"\n}}");
        assert_eq!(render!(choice_digest, Choice::Q(Bytes32(bytes))), expected);
    }
}

#[test]
fn pretty_formatter_restores_parent_indent() {
    let mut out = Vec::new();
    let mut json = Json::pretty(&mut out);
    let mut seq = json.serialize_seq(Some(2)).unwrap();
    seq.serialize_element(&Choice::Q(())).unwrap();
    seq.serialize_element(&Choice::<()>::N).unwrap();
    seq.end().unwrap();
    assert_eq!(out, b"[\n  {\n    \"Q\": null\n  },\n  \"N\"\n]");
}
