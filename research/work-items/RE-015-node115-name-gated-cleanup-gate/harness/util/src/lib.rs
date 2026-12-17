#[inline(never)]
pub fn is_dir(path: &str) -> bool { std::path::Path::new(path).is_dir() }
