// MIT. Only the sequence arities and struct names are modeled.
use serde::{
    de::value::{Error, SeqDeserializer},
    Deserialize,
};

#[allow(dead_code)]
#[derive(Deserialize)]
struct Bridge2 {
    a: u8,
    b: u8,
    c: u8,
    d: u8,
    e: u8,
    f: u8,
    g: u8,
    h: u8,
    i: u8,
    j: u8,
    k: u8,
    l: u8,
    m: u8,
    n: u8,
    o: u8,
}
#[allow(dead_code)]
#[derive(Deserialize)]
struct FinishedDeposit {
    a: u8,
    b: u8,
    c: u8,
}

#[inline(never)]
fn diagnostic<T: for<'de> Deserialize<'de>>(n: u8) -> Option<String> {
    T::deserialize(SeqDeserializer::<_, Error>::new(0..n))
        .err()
        .map(|e| e.to_string())
}

fn main() {
    for n in 0..=15 {
        std::hint::black_box(diagnostic::<Bridge2>(n));
        std::hint::black_box(diagnostic::<FinishedDeposit>(n));
    }
}

#[test]
fn short_sequences() {
    for (name, length, decode) in [
        (
            "Bridge2",
            15,
            diagnostic::<Bridge2> as fn(u8) -> Option<String>,
        ),
        ("FinishedDeposit", 3, diagnostic::<FinishedDeposit>),
    ] {
        for n in 0..length {
            assert_eq!(
                decode(n),
                Some(format!(
                    "invalid length {n}, expected struct {name} with {length} elements"
                ))
            );
        }
        assert_eq!(decode(length), None);
    }
}
