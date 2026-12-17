//! Static ABI experiment. Only link with compatible allocation and resolution providers.
#![crate_type = "lib"]
use std::mem::MaybeUninit as Pad;

#[repr(C)]
pub struct Pair(u64, u64, [Pad<u64>; 2]);
#[repr(C)]
pub struct Token([Pad<u8>; 72], u8, u8, [Pad<u8>; 270]);
#[repr(C)]
pub struct Context {
    pairs: Vec<Pair>,
    tokens: Vec<Token>,
    gap: [Pad<u64>; 3],
    links: Pad<u64>,
}
#[repr(C)]
pub struct Input {
    pair: u64,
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

unsafe extern "Rust" {
    fn resolve(out: &mut [Pad<u64>; 2], links: &Pad<u64>, base: u64);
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
    let total = r.total;
    let side_flag = r.flags[2];
    let a = r.flags[0];
    let duration = r.duration;
    let b = r.flags[1];
    let price = r.price;
    let millis = r.millis;
    let filled = r.filled;
    let value = r.value;
    let pair = &c.pairs[r.pair as usize];
    let mut buf = [Pad::uninit(); 2];
    unsafe { resolve(&mut buf, &c.links, pair.0) };
    let side = unsafe { buf[1].as_ptr().cast::<u8>().read() };

    let n = if side < 2 {
        unsafe { buf[0].assume_init() }
            .saturating_mul(10)
            .saturating_add(side as u64)
            .saturating_add(100000000)
    } else {
        r.pair
    };
    let name = match n {
        0 => Name::fixed(),
        1..100000000 => format!("{}{}", '@', n).into(),
        _ => format!("{}{}", '#', n - 100000000).into(),
    };
    let token = |i: u64| c.tokens.get(i as usize);
    let quantity = |n: u64| {
        if n == 0 {
            Some(0.)
        } else {
            Some(n as f64 / SCALE[token(pair.0)?.1 as usize])
        }
    };
    let (total, filled, ms, price) = (|| {
        let total = quantity(total)?;
        let filled = quantity(filled)?;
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
            let exp = token(pair.1)?.2 - token(pair.0)?.1;
            Some(price as f64 / SCALE[exp as usize])
        };
        Some((total, filled, ms, price))
    })()
    .unwrap();
    Output {
        price,
        name,
        gap: Pad::uninit(),
        marker: 2,
        total,
        filled,
        value: value as f64 / 1e8,
        minutes: ms as u64 / 60000,
        millis,
        user: r.user,
        flags: [side_flag, a, b],
    }
}

#[repr(C)]
struct Name(usize, *mut u8, usize);
impl From<String> for Name {
    fn from(s: String) -> Self {
        let (p, n, c) = s.into_raw_parts();
        Self(c, p, n)
    }
}
unsafe extern "C" {
    fn allocate(size: usize) -> *mut u8;
    fn release(ptr: *mut u8, size: usize, flags: u32);
}
impl Name {
    fn fixed() -> Self {
        unsafe {
            let p = allocate(9);
            if p.is_null() {
                std::alloc::handle_alloc_error(std::alloc::Layout::new::<[u8; 9]>())
            }
            p.copy_from_nonoverlapping(b"PURR/USDC".as_ptr(), 9);
            Self(9, p, 9)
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

// Compile-time contract with the wide caller.
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Input>() == 104 && offset_of!(Input, user) == 84);
    assert!(size_of::<Output>() == 120 && offset_of!(Output, flags) == 116);
    assert!(offset_of!(Context, links) == 72 && size_of::<Token>() == 344);
    assert!(size_of::<Pair>() == 32 && offset_of!(Output, millis) == 88);
};

#[cfg(test)]
mod cases;
