use std::hint::black_box;
#[inline(never)]
pub fn suffix() -> String {
    black_box(String::new as fn() -> String)()
}
#[inline(never)]
pub fn remove(path: &str) -> anyhow::Result<bool> {
    black_box(|_: &str| Ok(false))(path)
}
