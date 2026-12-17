use alloy_eip7702::SignedAuthorization;
use alloy_rlp::Decodable;
fn main() {
    let mut input = std::hint::black_box(&[][..]);
    let _ = std::hint::black_box(SignedAuthorization::decode(&mut input));
}
