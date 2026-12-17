pub mod annotation;
mod report;
pub use report::report;

#[inline(never)]
pub fn sort_large(v: &mut [(String, Value)], token: &&()) {
    std::hint::black_box(token);
    v.sort_by(|x, y| x.0.cmp(&y.0));
}

#[cfg(wide)]
type Value = annotation::Annotation;
#[cfg(not(wide))]
type Value = String;
