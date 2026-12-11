use node115_db::block_reader::index_policy::{IndexPolicy, PolicyError};
use node115_db::rocks_db::BlockHandle;
#[test]
fn loaded_reference_files_select_the_record_encoding() {
    for row in include_str!(
        "../../../research/work-items/RE-009-sst-index-properties-policy-115/expected.txt"
    )
    .lines()
    {
        let mut fields = row.split_ascii_whitespace();
        let _format = fields.next();
        let truth: Vec<_> = fields
            .next()
            .unwrap()
            .strip_prefix("oracle=")
            .unwrap()
            .split(',')
            .map(|n| n == "1")
            .collect();
        let properties: Vec<_> = fields
            .map(|s| {
                let (name, raw) = s.split_once('=').unwrap();
                let values: Vec<u8> = (0..raw.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
                    .collect();
                (name.as_bytes(), values)
            })
            .collect();
        let policy =
            IndexPolicy::from_properties(properties.iter().map(|(k, v)| (*k, v.as_slice())))
                .unwrap();
        assert_eq!(
            [
                policy.includes_sequence,
                policy.full_values,
                policy.has_first_key()
            ],
            truth.as_slice()
        );
        let prev = BlockHandle {
            offset: 30,
            size: 19,
        };
        assert_eq!(policy.delta_base(true, prev), None);
        assert_eq!(policy.delta_base(false, prev), (!truth[1]).then_some(prev));
        let key = b"user-key\x01\x09\0\0\0\0\0\0";
        assert_eq!(
            policy.user_separator(key).unwrap(),
            if truth[0] { &key[..8] } else { &key[..] }
        );
    }
}
#[test]
fn legacy_defaults_and_bad_field_types() {
    let p = IndexPolicy::from_properties([]).unwrap();
    assert!(p.full_values && p.includes_sequence && !p.has_first_key());
    assert_eq!(
        p.user_separator(&[1, 2]),
        Err(PolicyError::ShortInternalKey)
    );
    let key = b"rocksdb.index.key.is.user.key".as_slice();
    assert_eq!(
        IndexPolicy::from_properties([(key, &[0x80][..])]),
        Err(PolicyError::MalformedInteger)
    );
    assert_eq!(
        IndexPolicy::from_properties([(key, &[1][..]), (key, &[0][..])]),
        Err(PolicyError::DuplicateField)
    );
    assert_eq!(
        IndexPolicy::from_properties([(
            b"rocksdb.block.based.table.index.type".as_slice(),
            &[9, 0, 0, 0][..]
        )]),
        Err(PolicyError::UnknownIndex(9))
    );
}
