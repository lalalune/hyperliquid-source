use serde_core::de::Unexpected::*;
use unexpected3922::Token;
fn main() {
    for value in [
        Bool(false),
        Bool(true),
        Unsigned(u64::MAX),
        Signed(i64::MIN),
        Unit,
        Seq,
        Map,
    ] {
        println!("{}", Token(value));
    }
    for n in [
        0.,
        -0.,
        1.,
        -1.25,
        f64::MAX,
        f64::MIN_POSITIVE,
        f64::from_bits(1),
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
        -f64::NAN,
    ] {
        println!("{}", Token(Float(n)));
    }
}
