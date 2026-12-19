use serde::Serialize;
use std::hint::black_box;
pub mod names {
    use super::*;
    #[derive(Serialize, Default)]
    pub struct Pair(pub String, pub String);
    #[derive(Serialize, Default)]
    pub struct Token(pub u64);
}
use names::Pair;
#[derive(Serialize, Default)]
pub struct UnvalidatedCollection<T>(pub T);
#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RegisterQuestion {
    pub quote_token: names::Token,
    pub question_name_and_description: Pair,
    pub fallback_name_and_description: Pair,
    pub named_outcomes: UnvalidatedCollection<Vec<Pair>>,
}
fn one<T: Serialize, S: serde::Serializer>(x: &T, s: S) {
    let f: fn(&T, S) -> _ = T::serialize;
    let _ = black_box(black_box(f)(x, s));
}
#[inline(never)]
fn rmp<T: Serialize + Default>() {
    let value = black_box(T::default());
    for f in black_box([
        rmp_serde::to_vec::<T> as fn(&T) -> Result<Vec<u8>, _>,
        rmp_serde::to_vec_named::<T>,
    ]) {
        let _ = black_box(f(&value));
    }
    one(&value, &mut rmp_serde::Serializer::new(Vec::new()));
    one(
        &value,
        &mut rmp_serde::Serializer::new(Vec::new()).with_struct_map(),
    );
}
pub fn exercise_all(_: &[u8]) {
    rmp::<RegisterQuestion>();
    rmp::<Pair>();
    rmp::<UnvalidatedCollection<Vec<Pair>>>();
    rmp::<String>();
    rmp::<UnvalidatedCollection<Vec<u64>>>();
}
