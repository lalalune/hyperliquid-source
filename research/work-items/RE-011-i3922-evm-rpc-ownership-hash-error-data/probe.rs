// MIT. Independently authored expectation data probe, not a recovered Rust ABI.
use std::fmt;
pub trait Expected: Sync { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result; }
impl Expected for &str {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self) }
}
pub struct ByteExpected;
impl Expected for ByteExpected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("u8") }
}
#[no_mangle] pub static TEXT_EXPECTED: &dyn Expected = &"";
#[no_mangle] pub static BYTE_EXPECTED: &dyn Expected = &ByteExpected;
#[no_mangle] pub static HASH_WIDTH: usize = 32;
#[no_mangle] pub fn hash_expected() -> String {
    fmt::format(format_args!("exactly {} bytes", HASH_WIDTH))
}
struct Show<'a>(&'a dyn Expected);
impl fmt::Display for Show<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.0.fmt(f) }
}
fn main() {
    assert_eq!(hash_expected(), "exactly 32 bytes");
    assert_eq!(format!("{}", Show(BYTE_EXPECTED)), "u8");
    for n in 0..=33 {
        let text = format!("exactly {n} bytes");
        assert_eq!(format!("{}", Show(&text.as_str())), text);
        assert_eq!(text == hash_expected(), n == 32);
    }
    println!("PASS: 34 width expectations, string forwarding, and byte expectation");
}
