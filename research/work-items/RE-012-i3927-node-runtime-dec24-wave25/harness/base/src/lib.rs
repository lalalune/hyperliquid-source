//! Shared helpers as the replica line writer uses them. Bodies are stand-ins unless noted.
pub use anyhow::Error;

pub mod dirs;
pub mod liner;
pub mod lu;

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
