use node115_info_request_value::to_value;
#[path = "../src/unit_content.rs"]
mod unit_content;
use node115_info_request_value::{InfoRequest, RequestValue};
use unit_content::{UnitContent::*, UnitRequestError::*, decode_unit_request};

#[test]
fn unit_map_discards_extra_pairs_and_uses_the_wire_spelling() {
    let extra = [
        ("unused", RequestValue::Null),
        (
            "nested",
            RequestValue::Object(vec![("x", RequestValue::Bool(true))]),
        ),
    ];
    let tag = "allBorrowLendReserveStates";
    let request = decode_unit_request(tag, Map(&extra)).unwrap();
    assert_eq!(request, InfoRequest::AllBorrowLendReserveStates);
    assert_eq!(
        to_value(&request),
        RequestValue::Object(vec![("type", RequestValue::String(tag.into()))])
    );
    for other in [
        "AllBoleReserveStates",
        "allBoleReserveStates",
        "webData2",
        "",
    ] {
        assert_eq!(decode_unit_request(other, Map(&[])), Err(NotUnitTag));
    }
}

#[test]
fn unit_sequence_requires_empty_remainder() {
    let items = [RequestValue::Null, RequestValue::Unsigned(u64::MAX)];
    assert_eq!(
        decode_unit_request("outcomeMeta", Sequence(&[])),
        Ok(InfoRequest::OutcomeMeta)
    );
    for n in 1..=items.len() {
        assert_eq!(
            decode_unit_request("outcomeMeta", Sequence(&items[..n])),
            Err(InvalidLength(n))
        );
    }
}
