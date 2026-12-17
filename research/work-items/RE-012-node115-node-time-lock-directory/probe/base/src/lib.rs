//! Shared helpers as the time-lock directory uses them. Each module fills its own codegen unit.
pub use anyhow::Error;

pub mod command;
pub mod config;
pub mod fu;
pub mod lu;

extern "Rust" {
    /// Opaque work that may unwind. Defined by the binary.
    fn opaque(p: *const u8);
}

/// Formatting bodies that make a module too large to be merged with another.
macro_rules! filler {
    ($($name:ident $width:literal)*) => { $(
        #[inline(never)]
        pub fn $name(a: &str, b: f64, c: u64) -> String {
            format!("{a}{b}{c}{a:?}{b:?}{c:?}{a:>1$}{b:.1$}{c:x}{0}", $width, $width)
        }
    )* };
}
pub(crate) use filler;
