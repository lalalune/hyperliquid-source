//! The shared record writer and stand-ins for what it calls. Each module fills its own codegen unit.
pub mod metrics;
pub mod records;

extern "Rust" {
    /// Opaque work that may unwind. Defined by the binary.
    fn opaque(p: *const u8);
}

/// Formatting bodies that make a module too large to be merged with another.
#[macro_export]
macro_rules! filler {
    ($($name:ident $width:literal)*) => { $(
        #[inline(never)]
        pub fn $name(a: &str, b: f64, c: u64) -> String {
            format!("{a}{b}{c}{a:?}{b:?}{c:?}{a:>1$}{b:.1$}{c:x}{0}", $width, $width)
        }
    )* };
}

/// Stand-in for 0x2eabb50, the hexadecimal text of impl-serde.
#[inline(never)]
pub fn to_hex<'a>(text: &'a mut [u8], bytes: &[u8], skip: bool) -> &'a str {
    let mut at = 2;
    text[..2].copy_from_slice(b"0x");
    for byte in bytes {
        for digit in [byte >> 4, byte & 15] {
            if !(skip && at == 2 && digit == 0) {
                text[at] = b"0123456789abcdef"[digit as usize];
                at += 1;
            }
        }
    }
    std::str::from_utf8(&text[..at]).unwrap()
}
