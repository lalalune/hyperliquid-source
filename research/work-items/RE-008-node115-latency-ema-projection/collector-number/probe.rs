extern crate alloc;
#[path = "../../../../src/node115-latency-ema-projection/number.rs"]
pub mod number;

// Keep the shared RawVec reserve helper generic over element layouts.
pub fn reserve_words(words: &mut Vec<u64>, extra: usize) {
    words.reserve(extra)
}

#[test]
fn tokens() {
    for (v, text) in [
        (0.0, "0.0"),
        (-0.0, "-0.0"),
        (1.0, "1.0"),
        (1e-5, "0.00001"),
        (1e-6, "1e-6"),
        (1e16, "1e+16"),
        (f64::from_bits(1), "5e-324"),
        (f64::MIN_POSITIVE, "2.2250738585072014e-308"),
        (f64::MAX, "1.7976931348623157e+308"),
        (f64::INFINITY, "null"),
        (f64::NEG_INFINITY, "null"),
        (f64::from_bits(0xfff0000000000001), "null"),
        (f64::NAN, "null"),
    ] {
        for free in [0, 3, 4, text.len() - 1, text.len(), 32] {
            let mut buf = Vec::with_capacity(free + 1);
            buf.push(b',');
            assert_eq!(number::append(&v, &mut number::Sink(&mut buf)), 0);
            assert_eq!(buf, format!(",{text}").as_bytes());
        }
    }
}
