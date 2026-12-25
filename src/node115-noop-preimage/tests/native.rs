#[path = "../src/native.rs"]
mod native;
use native::{agent_fields, native_preimage};

#[test]
fn absent_fields_ignore_stale_storage_and_high_selector_bits() {
    let mut record = [0xff; 45];
    record[..4].copy_from_slice(&0x101_u32.to_le_bytes());
    record[16..24].fill(0);
    record[24] = 2;
    let value = native_preimage(&record).unwrap();
    assert_eq!(value.as_bytes(), b"\x81\xa4type\xa4noop\0\0\0\0\0\0\0\0\0");
    let result = agent_fields(&value, 0xffff_ff03);
    assert_eq!(result.source, b'a');
    assert_eq!(result.chain_id, 1337);
    assert_eq!(agent_fields(&value, 3), result);
    assert_eq!(agent_fields(&value, 0x300).source, b'b');
    assert_eq!(agent_fields(&value, 0).connection_id, result.connection_id);
}

#[test]
fn last_vault_byte_is_required_only_on_the_present_path() {
    let mut record = [0; 45];
    record[0] = 1;
    for tag in 0..=u8::MAX {
        record[24] = tag;
        let minimum = if tag == 1 { 45 } else { 25 };
        for len in 0..=45 {
            let result = native_preimage(&record[..len]);
            assert_eq!(result.is_some(), len >= minimum);
            if let Some(value) = result {
                assert_eq!(value.as_bytes().len(), minimum + 4);
            }
        }
    }
}

#[test]
fn native_integer_fields_reverse_but_the_unaligned_vault_does_not() {
    let mut record: [u8; 45] = core::array::from_fn(|i| i as u8);
    record[..4].copy_from_slice(&1u32.to_le_bytes());
    record[24] = 1;
    let input = native_preimage(&record).unwrap();
    let suffix = &input.as_bytes()[11..];
    assert_eq!(&suffix[..9], &[23, 22, 21, 20, 19, 18, 17, 16, 1]);
    assert_eq!(&suffix[9..29], &record[25..45]);
    assert_eq!(&suffix[29..], &[0, 15, 14, 13, 12, 11, 10, 9, 8]);
}
