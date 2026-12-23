#[test]
fn nested_addresses() {
    use std::mem::{size_of, offset_of};
    type Row = (Address, Results);
    assert_eq!(size_of::<Row>(), 56);
    assert_eq!(offset_of!(Row, 1), 24);
    assert_eq!(size_of::<Iter<Address, Results>>(), 72);
    let input = ReadPrecompileInput {
        input: Data(std::num::NonZeroUsize::MIN, &[0xab], std::cell::Cell::new(0)),
        gas_limit: 41,
    };
    let inner = Calls::Rows(VecDeque::from([(input, ReadPrecompileResult::OutOfGas)]));
    let rows = Calls::Rows(VecDeque::from([
        (H160([0; 20]), inner), (H160([255; 20]), Calls::Map(BTreeMap::new()))
    ]));
    let bytes = serde_json::to_vec(&rows).unwrap();
    assert_eq!(bytes, br#"[["0x0000000000000000000000000000000000000000",[[{"input":"0xab","gas_limit":41},"OutOfGas"]]],["0xffffffffffffffffffffffffffffffffffffffff",[]]]"#);
    let empty: Calls<Address, Results> = Calls::Map(BTreeMap::new());
    assert_eq!(serde_json::to_vec(&empty).unwrap(), b"[]");
}
