//! RE-015 harness: a LazyLock of a zero-sized type with the default fn() -> T initializer (MIT).
mod crit_msg {
    use std::sync::LazyLock;

    pub struct Applied;

    pub static APPLIED: LazyLock<Applied> = LazyLock::new(|| Applied);

    #[inline(never)]
    pub fn ensure_applied() {
        LazyLock::force(&APPLIED);
    }
}

fn main() {
    crit_msg::ensure_applied();
}
