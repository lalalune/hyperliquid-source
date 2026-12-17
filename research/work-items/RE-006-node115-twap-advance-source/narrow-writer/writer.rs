//! Narrow TWAP detail for compatible allocation providers.
use std::mem::MaybeUninit as Pad;

#[repr(C)]
pub struct Asset {
    name: Vec<u8>,
    opaque: [Pad<u8>; 5],
    decimals: u8,
}
#[repr(C)]
pub struct Context {
    rows: Vec<Asset>,
    opaque: [Pad<u64>; 7],
    group: u64,
}
#[repr(C)]
pub struct Input {
    asset: u64,
    total: u64,
    duration: f64,
    price: u64,
    flags: [u8; 3],
    millis: u64,
    filled: u64,
    value: u64,
    tail: [Pad<u8>; 20],
    user: [u8; 20],
}
#[repr(C)]
pub struct Output {
    price: Option<f64>,
    name: Name,
    gap: Pad<u64>,
    marker: u8,
    total: f64,
    filled: f64,
    value: f64,
    minutes: u64,
    millis: u64,
    user: [u8; 20],
    flags: [u8; 3],
}

static SCALE: [f64; 256] = {
    let mut a = [1.; 256];
    let mut i = 1;
    while i < 256 {
        a[i] = a[i - 1] * 10.;
        i += 1;
    }
    a
};

#[no_mangle]
pub fn describe(r: &Input, c: &Context) -> Output {
    let id = r.asset;
    let total = r.total;
    let side_flag = r.flags[2];
    let a = r.flags[0];
    let duration = r.duration;
    let b = r.flags[1];
    let price = r.price;
    let millis = r.millis;
    let filled = r.filled;
    let value = r.value;
    let lookup = || {
        if id / 10000 == c.group {
            c.rows.get((id % 10000) as usize)
        } else {
            None
        }
    };
    let name = Name::copy(lookup().map_or(&[], |row| row.name.as_slice()));
    let quantities = match lookup() {
        Some(row) => {
            let scale = |n: u64| {
                if n == 0 {
                    0.
                } else {
                    n as f64 / SCALE[row.decimals as usize]
                }
            };
            Some((scale(total), scale(filled)))
        }
        None if total == 0 && filled == 0 => Some((0., 0.)),
        None => None,
    };
    let (total, filled) = quantities.unwrap();
    let ms = (duration * 1000.).round();
    let ms = if ms.is_finite() {
        if (0.0..=u64::MAX as f64).contains(&ms) {
            ms
        } else {
            ms.clamp(0., u64::MAX as f64)
        }
    } else {
        0.
    };
    let price = if price == 0 {
        None
    } else {
        let row = c
            .rows
            .get((id % 10000) as usize)
            .filter(|_| id / 10000 == c.group);
        let exp = 6 - row.unwrap().decimals;
        Some(price as f64 / SCALE[exp as usize])
    };
    Output {
        price,
        name,
        gap: Pad::uninit(),
        marker: 2,
        total,
        filled,
        value: value as f64 / 1e6,
        minutes: ms as u64 / 60000,
        millis,
        user: r.user,
        flags: [side_flag, a, b],
    }
}

#[repr(C)]
struct Name(usize, *mut u8, usize);
unsafe extern "C" {
    fn allocate(size: usize) -> *mut u8;
    fn release(ptr: *mut u8, size: usize, flags: u32);
}
impl Name {
    fn copy(bytes: &[u8]) -> Self {
        let n = bytes.len();
        if n == 0 {
            return Self(0, std::ptr::dangling_mut(), 0);
        }
        unsafe {
            let p = allocate(n);
            if p.is_null() {
                std::alloc::handle_alloc_error(std::alloc::Layout::for_value(bytes))
            }
            p.copy_from_nonoverlapping(bytes.as_ptr(), n);
            Self(n, p, n)
        }
    }
}
impl Drop for Name {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { release(self.1, self.0, 0) }
        }
    }
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Asset>() == 32 && offset_of!(Asset, decimals) == 29);
    assert!(offset_of!(Context, group) == 80 && size_of::<Output>() == 120);
    assert!(offset_of!(Output, flags) == 116 && offset_of!(Output, user) == 96);
};

#[cfg(rows)]
include!("cases.rs");
