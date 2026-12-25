//! Shared helpers as the artifact module uses them. Each module fills its own codegen unit.
pub use anyhow::{self, Error};

pub mod build_mode;
pub mod critical;
pub mod data_cache;
pub mod index;
pub mod lock;
pub mod lu;
pub mod thread;

unsafe extern "Rust" {
    /// Opaque work that may unwind. Defined by the binary.
    fn opaque(p: *const u8);
}

/// Opaque work on two addresses that is too large to be inlined into a caller.
/// `#[inline(never)]` on a generic function would export it and change the form of the calls to it.
#[macro_export]
macro_rules! bulk {
    ($a:expr, $b:expr) => {{
        let (a, b): (*const u8, *const u8) = ($a, $b);
        $crate::bulk!(@4 a b);
        $crate::bulk!(@4 b a);
        $crate::bulk!(@4 a b);
        $crate::bulk!(@4 b a);
    }};
    (@4 $a:ident $b:ident) => {
        $crate::work($a);
        $crate::work($b);
        $crate::work($a.wrapping_add(1));
        $crate::work($b.wrapping_add(2));
    };
}
#[inline(always)]
pub fn work(p: *const u8) {
    unsafe { opaque(p) }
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
