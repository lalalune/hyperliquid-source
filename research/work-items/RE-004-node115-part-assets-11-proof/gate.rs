include!("layout.rs");
#[inline(never)]
pub fn check(
    _: usize,
    _: usize,
    key: &[u8; 20],
    price: u64,
    reference: u64,
    distance: f64,
) -> Result<(), L1Err> {
    if helper::exempt(key) {
        return Ok(());
    }
    if gates::band_admits(price, reference, distance) {
        Ok(())
    } else {
        Err(L1Err::OracleDev(distance * gates::BAND_PAYLOAD_SCALE))
    }
}
fn main() {
    let run = std::hint::black_box(
        check as fn(usize, usize, &[u8; 20], u64, u64, f64) -> Result<(), L1Err>,
    );
    for key in spot::EXEMPT_KEYS {
        assert!(run(0, 0, &key, 0, 0, 0.25).is_ok());
        for i in 0..20 {
            let mut changed = key;
            changed[i] ^= 1;
            assert!(matches!(
                run(0, 0, &changed, 0, 0, 0.25),
                Err(L1Err::OracleDev(25.0))
            ));
        }
    }
    for (price, accepted) in [(1, false), (2, true), (4, true), (5, false)] {
        assert_eq!(run(0, 0, &[0; 20], price, 2, 0.5).is_ok(), accepted);
    }
    println!("Rust: 8 exemptions, 160 single-bit misses, 4 half-band edges passed");
}
