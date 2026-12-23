//! RE-005 invalidation-native-array, observations at 0x4526ccc and 0x45266a1.
use node115_bridge_request_abi::invalidation::{encode, Error};

fn request(count: u64) -> [u8; 40] {
    let mut bytes = [0xff; 40];
    bytes[0] = 7;
    bytes[24..32].copy_from_slice(&0x123456u64.to_le_bytes());
    bytes[32..].copy_from_slice(&count.to_le_bytes());
    bytes
}

#[test]
fn one_message_with_spare_storage() {
    let data: [u8; 64] = core::array::from_fn(|i| (71 * i) as u8);
    let mut dst = [0xff; 225];
    let n = encode(
        &request(1),
        |ptr, size| {
            assert_eq!((ptr, size), (0x123456, 32));
            Some(&data)
        },
        &mut dst,
    )
    .unwrap();
    assert_eq!(n, 224);
    let mut expected = [0; 224];
    expected[31] = 96;
    expected[63] = 160;
    expected[88..96].fill(255);
    expected[127] = 21;
    expected[128..149].copy_from_slice(b"invalidateWithdrawals");
    expected[191] = 1;
    expected[192..].copy_from_slice(&data[..32]);
    assert_eq!(dst[..n], expected);
    assert_eq!(dst[n], 255);
}

#[test]
fn overflow_preserves_truncated_size_without_reading_storage() {
    let mut dst = [0xcc; 192];
    for (count, size) in [(1 << 58, 1 << 63), (1 << 59, 0), (u64::MAX, u64::MAX - 31)] {
        assert_eq!(
            encode(&request(count), |_, _| panic!(), &mut dst),
            Err(Error::CloneOverflow(size))
        );
        assert_eq!(dst, [0xcc; 192]);
    }
    assert_eq!(encode(&request(0), |_, _| panic!(), &mut dst), Ok(192));
    assert_eq!(&dst[160..], &[0; 32]);
}
