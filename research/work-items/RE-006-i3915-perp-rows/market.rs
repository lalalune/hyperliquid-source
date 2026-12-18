#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    // Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    // SAFETY: static archive only. Requires the matching prefixed jemalloc
    // ABI at final link. Tests use the platform allocator instead.
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if flags(layout) == 0 {
                unsafe { _rjem_malloc(layout.size()) }
            } else {
                unsafe { _rjem_mallocx(layout.size(), flags(layout)) }
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            unsafe { _rjem_sdallocx(p, layout.size(), flags(layout)) };
        }
    }
}
#[repr(C)]
pub struct Meta {
    infos: Vec<Info>,
    pad: [u64; 7],
    dex: usize,
}
#[repr(C)]
struct Info {
    name: String,
    pad: [u8; 5],
    scale: u8,
    rest: [u8; 2],
}
fn optional(m: &Meta, index: usize) -> Option<&Info> {
    if index / 10000 == m.dex {
        m.infos.get(index % 10000)
    } else {
        None
    }
}
fn info(m: &Meta, index: usize) -> &Info {
    optional(m, index).unwrap()
}
const POW: [f64; 256] = {
    let mut p = [1.; 256];
    let mut i = 1;
    while i < 256 {
        p[i] = p[i - 1] * 10.;
        i += 1;
    }
    p
};

fn amount(m: &Meta, index: usize, n: u64) -> f64 {
    if n == 0 {
        0.
    } else {
        n as f64 / POW[info(m, index).scale as usize]
    }
}
fn price(m: &Meta, index: usize, n: u64) -> f64 {
    let exp = 6 - info(m, index).scale;
    n as f64 / POW[exp as usize]
}
mod names {
    use super::*;
    pub fn symbol(m: &Meta, i: usize) -> String {
        optional(m, i).map(|t| t.name.clone()).unwrap_or_default()
    }
}
#[cfg(test)]
fn meta() -> Meta {
    Meta {
        infos: vec![Info {
            name: "TEST".into(),
            pad: [0; 5],
            scale: 3,
            rest: [0; 2],
        }],
        pad: [0; 7],
        dex: 1,
    }
}
#[cfg(test)]
#[test]
fn market_boundaries() {
    use std::mem::{offset_of, size_of};
    assert_eq!(offset_of!(Meta, dex), 0x50);
    assert_eq!(size_of::<Info>(), 32);
    assert_eq!(offset_of!(Info, scale), 0x1d);
    let mut m = meta();
    for i in [0, 9999, 10001, 20000, usize::MAX] {
        assert_eq!(names::symbol(&m, i), "");
        assert_eq!(amount(&m, i, 0), 0.);
        assert!(std::panic::catch_unwind(|| price(&m, i, 0)).is_err());
        assert!(std::panic::catch_unwind(|| amount(&m, i, 1)).is_err());
    }
    m.infos[0].name.clear();
    assert_eq!(names::symbol(&m, 10000), "");
    for scale in 0u8..=6 {
        m.infos[0].scale = scale;
        assert_eq!(price(&m, 10000, 1_000_000), 10u64.pow(scale.into()) as f64);
        assert_eq!(
            amount(&m, 10000, 1_000_000),
            10u64.pow((6 - scale).into()) as f64
        );
    }
    for scale in [7, 255] {
        m.infos[0].scale = scale;
        assert!(std::panic::catch_unwind(|| price(&m, 10000, 1)).is_err());
    }
}
