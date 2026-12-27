#![forbid(unsafe_code)]
use std::sync::Arc;

pub struct InnerA(pub [u8; 64]);
pub struct InnerB(pub [u8; 64]);
pub struct InnerC(pub [u8; 64]);

pub struct RollingOut {
    pub name: String,
    pub raw: [u64; 0x248 / 8],
}

#[inline(never)]
pub fn make_rolling(flag: bool, name: &str, thresh: f64) -> RollingOut {
    if flag && name.is_empty() && thresh < 0.0 {
        panic!("boom");
    }
    RollingOut {
        name: String::from(name),
        raw: [0; 0x248 / 8],
    }
}

pub fn force_got(a: Arc<InnerA>, b: Arc<InnerB>, c: Arc<InnerC>) {
    drop(a);
    drop(b);
    drop(c);
}
