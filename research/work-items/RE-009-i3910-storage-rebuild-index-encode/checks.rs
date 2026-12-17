extern crate node115_block_handle_codec;
#[path = "../../../src/node115-db/src/block_reader/index_value.rs"]
mod index_value;
use index_value::IndexEntry;
use node115_block_handle_codec::BlockHandle;

#[test]
fn frozen_wire_boundaries() {
    // Literal vectors follow the native sub/double/sar/xor sequence and
    // unsigned base-128 loop, independent of the Rust decoder.
    let cases: &[(u64, u64, &[u8])] = &[
        (0, 0, &[0]), (1, 0, &[2]), (0, 1, &[1]),
        (63, 0, &[126]), (64, 0, &[128, 1]),
        (0, 64, &[127]), (0, 65, &[129, 1]),
        (u64::MAX, 0, &[1]), (0, u64::MAX, &[2]),
        (1 << 63, 0, &[255,255,255,255,255,255,255,255,255,1]),
        ((1 << 63)-1, 0, &[254,255,255,255,255,255,255,255,255,1]),
        (0, 1 << 63, &[255,255,255,255,255,255,255,255,255,1]),
    ];
    for &(size, previous_size, wire) in cases {
        let previous = BlockHandle { offset: u64::MAX - 3, size: previous_size };
        for key in [None, Some(&[][..]), Some(&[0,255,128,1][..])] {
            let entry = IndexEntry { handle: BlockHandle { offset: 42, size }, first_internal_key: key };
            let mut output = vec![0xa5];
            entry.append_to(&mut output, Some(previous));
            let mut expected = vec![0xa5];
            expected.extend_from_slice(wire);
            if let Some(k) = key { expected.push(k.len() as u8); expected.extend_from_slice(k); }
            assert_eq!(output, expected);
            output.push(0xcc);
            let (read, rest) = IndexEntry::read(&output[1..], Some(previous), key.is_some()).unwrap();
            assert_eq!(read.handle.size, size);
            assert_eq!(read.handle.offset, previous.offset.wrapping_add(previous_size).wrapping_add(5));
            assert_eq!(read.first_internal_key, key);
            assert_eq!(rest, &[0xcc]);
            // The delta encoder must ignore the supplied current offset.
            let other = IndexEntry { handle: BlockHandle { offset: 9999, size }, first_internal_key: key };
            let mut changed = vec![0xa5]; other.append_to(&mut changed, Some(previous));
            assert_eq!(changed, expected);
        }
    }
}

#[test]
fn absolute_and_first_key_lengths() {
    let entry = IndexEntry { handle: BlockHandle { offset: 128, size: 16384 }, first_internal_key: None };
    let mut output = vec![0xa5]; entry.append_to(&mut output, None);
    assert_eq!(output, [0xa5,128,1,128,128,1]);
    for (length, prefix) in [(0, vec![0]), (127, vec![127]), (128, vec![128,1]),
        (16383, vec![255,127]), (16384, vec![128,128,1])] {
        let key = vec![0x81; length];
        let entry = IndexEntry { handle: BlockHandle { offset: 0, size: 0 }, first_internal_key: Some(&key) };
        let mut output = vec![]; entry.append_to(&mut output, None);
        let mut expected = vec![0,0]; expected.extend(prefix); expected.extend(&key);
        assert_eq!(output, expected);
        let (read, rest) = IndexEntry::read(&output, None, true).unwrap();
        assert_eq!(read, entry); assert!(rest.is_empty());
        // Missing terminal data must not be accepted as a complete first key.
        assert!(IndexEntry::read(&output[..output.len()-1], None, true).is_err());
    }
}
