//! Shared helpers as the connection module uses them. Each module fills its own codegen unit.
pub use anyhow::{self, Error};

pub mod buckets;
pub mod critical;
pub mod lock;
pub mod lu;
pub mod tracker;

unsafe extern "Rust" {
    /// Opaque work that may unwind. Defined by the binary.
    fn opaque(p: *const u8);
}

/// Opaque work on two addresses that is too large to be inlined into a caller.
/// `#[inline(never)]` on a generic function would export it and change the form of the calls to it.
macro_rules! bulk {
    ($a:expr, $b:expr) => {{
        let (a, b): (*const u8, *const u8) = ($a, $b);
        unsafe {
            crate::bulk!(@4 a b);
            crate::bulk!(@4 b a);
            crate::bulk!(@4 a b);
            crate::bulk!(@4 b a);
        }
    }};
    (@4 $a:ident $b:ident) => {
        crate::opaque($a);
        crate::opaque($b);
        crate::opaque($a.wrapping_add(1));
        crate::opaque($b.wrapping_add(2));
    };
}
pub(crate) use bulk;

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
