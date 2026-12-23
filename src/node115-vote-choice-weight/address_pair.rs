/// Encode the enclosing pair observed at node #115 VA 0x228dc90.
/// The outer array is fixed even when the inner record uses map framing.
/// Only the returned prefix is active. The address role is unspecified.
pub fn encode_address_pair<'a>(
    output: &'a mut [u8; 77],
    address: &[u8; 20],
    mode: u8,
    choice: u8,
    weight: u64,
) -> &'a [u8] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    output[..5].copy_from_slice(b"\x92\xd9\x2a0x");
    for (digit_pair, &byte) in output[5..45].chunks_exact_mut(2).zip(address) {
        digit_pair[0] = HEX[usize::from(byte >> 4)];
        digit_pair[1] = HEX[usize::from(byte & 15)];
    }
    let record = node115_vote_choice_weight::encode(mode, choice, weight);
    let end = 45 + record.as_slice().len();
    output[45..end].copy_from_slice(record.as_slice());
    &output[..end]
}
