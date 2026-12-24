//! Upstream crate: calls into it go through the GOT, as in #115.
use std::hint::black_box;
use std::mem::MaybeUninit;
use std::sync::LazyLock;

/// Layout stand-in for the static configuration (0x64f06c0): three strings and the host byte.
pub struct Static {
    pub home_dir: String,
    pub cham_dir: String,
    pub code_dir: String,
    pub host: u8,
}
pub static CONFIG: LazyLock<Static> = LazyLock::new(|| Static {
    home_dir: black_box(String::new()),
    cham_dir: black_box(String::new()),
    code_dir: black_box(String::new()),
    host: black_box(0),
});

/// The path together with eight bytes that this caller leaves unwritten; see the README.
pub struct Source {
    pub path: String,
    pub other: MaybeUninit<u64>,
}

/// Not generic and not marked inline: its body is compiled here and imported by thin LTO. The two lazy statics of the
/// loader then use separate copies of the standard library location, as in #115.
pub fn source() -> Source {
    Source {
        path: format!("{}/hyperliquid_data/node_config.json", CONFIG.cham_dir),
        other: MaybeUninit::uninit(),
    }
}

/// One non-null pointer, like the error type of #115.
pub type Error = Box<u64>;

/// Twelve bytes: a non-zero date and two time words.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time(pub u32, pub u32, pub u32);

/// Stand-in for 0x15027d0. Only its call boundary is compared.
#[inline(never)]
pub fn modified_time(path: &str) -> Result<Time, Error> {
    black_box(path);
    if black_box(false) {
        panic!()
    }
    if black_box(false) {
        Err(Box::new(1))
    } else {
        Ok(black_box(Time(1, 2, 3)))
    }
}
