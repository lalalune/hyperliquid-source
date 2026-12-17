use std::hint::black_box;

#[derive(Clone, Copy)]
pub enum Leverage {
    Cross(u32),
    Isolated(u32, u64),
}

impl Leverage {
    #[inline(always)]
    pub fn value(&self) -> u32 {
        match *self {
            Leverage::Cross(value) | Leverage::Isolated(value, _) => value,
        }
    }
}

#[repr(C)]
pub struct Meta {
    pub words: [u64; 12],
}

/// Stands in for 0x420adb0.
#[inline(never)]
pub fn default_leverage(asset: u64, meta: &Meta) -> Leverage {
    black_box((asset, meta));
    if black_box(true) {
        Leverage::Cross(black_box(1))
    } else {
        Leverage::Isolated(black_box(1), black_box(1))
    }
}
