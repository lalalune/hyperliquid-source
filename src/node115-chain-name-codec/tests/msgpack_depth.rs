use node115_chain_name_codec::msgpack::decode_chain_msgpack_with_depth;

const DEPTH: &str =
    include_str!("../../../research/work-items/RE-015-node115-part-constants-01-proof/depth.txt");

#[test]
fn identifier_depth_against_node_115() {
    let mut count = 0;
    for row in DEPTH.lines().skip(1) {
        let fields: Vec<_> = row.split_whitespace().collect();
        let [hex, depth, tag, used, left, _check] = fields.as_slice() else {
            panic!("bad row {row}");
        };
        let input: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let (result, consumed, remaining) =
            decode_chain_msgpack_with_depth(&input, depth.parse().unwrap());
        let actual = result.map_or_else(|err| err.tag(), |_| 9);
        assert_eq!(
            (actual, consumed, remaining),
            (
                tag.parse().unwrap(),
                used.parse().unwrap(),
                left.parse().unwrap()
            ),
            "{row}"
        );
        count += 1;
    }
    assert_eq!(count, 333);
}
