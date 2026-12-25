//! Minimal stand-in for base's process-local build-mode LazyLock and Singleton drop hook.
//! Independently authored MIT probe for node #115 0x1696780..0x1696867.
use std::sync::LazyLock;

#[inline(never)]
fn init_build_mode() -> [u64; 3] {
    std::hint::black_box([1, 2, 3])
}

#[cfg(not(neg_pub_static))]
static BUILD_MODE: LazyLock<[u64; 3]> = LazyLock::new(init_build_mode);

#[cfg(neg_pub_static)]
pub static BUILD_MODE: LazyLock<[u64; 3]> = LazyLock::new(init_build_mode);

pub fn get_build_mode() -> &'static [u64; 3] {
    &*BUILD_MODE
}

pub struct Singleton {
    pub namespace: &'static str,
    pub name: String,
    pub renamed: bool,
}

impl Drop for Singleton {
    #[inline(never)]
    fn drop(&mut self) {
        if std::hint::black_box(false) {
            panic!("singleton release");
        }
        std::hint::black_box(self);
    }
}
