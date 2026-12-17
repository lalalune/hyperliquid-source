//! Normal continuation at #115 ELF VA 0x44d73c7.

/// Consume initialized snapshots of the two helper results. The expected
/// address is the separate RCX input, independent of the two lookup keys.
/// Only the second helper is lazy. None means the caller output has been
/// written with an early result. Some supplies the bytes for the lookup path
/// and leaves output untouched. No cryptographic operation is performed.
pub fn withdrawal_reply(
    expected: &[u8; 20],
    first: &[u8; 21],
    second: impl FnOnce() -> [u8; 112],
    output: &mut [u8; 112],
) -> Option<[u8; 32]> {
    if first[0] == 1 {
        output[..2].copy_from_slice(&0x7eu16.to_le_bytes());
        output[8..16].copy_from_slice(&first[8..16]);
        return None;
    }
    if &first[1..] != expected {
        output[..2].copy_from_slice(&0x12eu16.to_le_bytes());
        return None;
    }
    let reply = second();
    if reply[..2] != 0x1a2u16.to_le_bytes() {
        *output = reply;
        return None;
    }
    Some(reply[2..34].try_into().unwrap())
}
