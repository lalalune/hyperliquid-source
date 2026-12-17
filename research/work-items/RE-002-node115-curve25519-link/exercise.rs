use curve25519_dalek_ng::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use std::hint::black_box;
fn main() {
    let point = CompressedEdwardsY(black_box([2; 32])).decompress().unwrap();
    let scale = Scalar::from_bytes_mod_order(black_box([17; 32]));
    let tweak = Scalar::from_bytes_mod_order(black_box([51; 32]));
    black_box(EdwardsPoint::vartime_double_scalar_mul_basepoint(
        &scale, &point, &tweak,
    ));
}
