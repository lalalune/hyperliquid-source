#![forbid(unsafe_code)]

pub mod metrics;
pub mod records;

#[macro_export]
macro_rules! filler {
    ($($name:ident $width:literal)*) => { $(
        #[inline(never)]
        pub fn $name(a: &str, b: f64, c: u64) -> String {
            std::hint::black_box(format!(
                "{a}{b}{c}{a:?}{b:?}{c:?}{a:>1$}{b:.1$}{c:x}{0}",
                $width, $width
            ))
        }
    )* };
}
