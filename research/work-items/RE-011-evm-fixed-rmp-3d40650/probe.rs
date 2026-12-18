// RE-011 #3918, MIT. Instantiate the upstream owned and FallibleWriter paths.
use alloy_primitives::FixedBytes;
use serde::Serialize;
use std::hint::black_box;

type Field = FixedBytes<WIDTH>;

fn main() {
    let f = black_box(Field::serialize::<&mut rmp_serde::Serializer<Vec<u8>>>);
    let b = black_box(Field::ZERO);
    let mut s = rmp_serde::Serializer::new(Vec::new());
    f(&b, &mut s).unwrap();
    black_box(rmp_serde::to_vec(&b).unwrap());
    black_box(rmp_serde::to_vec_named(&b).unwrap());
}
