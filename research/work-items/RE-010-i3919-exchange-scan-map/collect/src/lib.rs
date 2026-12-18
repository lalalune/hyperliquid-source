//! MIT. Adapted from RE-010-i3919-exchange-l1map-from-string-rows.
//! DEX layouts and holding predicate adapted from MIT RE-004-i3908-b10-cap-count-scan-and-amount.
//! Unresolved allocator calls model the observed allocation ABI.
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline]
fn layout_to_flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size {
        0
    } else {
        align.trailing_zeros() as i32
    }
}
pub struct Je;
unsafe impl GlobalAlloc for Je {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = layout_to_flags(l.align(), l.size());
        unsafe {
            if f == 0 {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), f)
            }
        }
    }
    #[inline]
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let f = layout_to_flags(l.align(), n);
        unsafe {
            if f == 0 {
                _rjem_realloc(p, n)
            } else {
                _rjem_rallocx(p, n, f)
            }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), layout_to_flags(l.align(), l.size())) }
    }
}
#[global_allocator]
static A: Je = Je;

pub type User = [u8; 20];

#[repr(C)]
pub struct PerpInfo {
    pub name: String,        // +0x00
    pub table: u32,          // +0x18
    pub only_isolated: bool, // +0x1c
    pub sz_decimals: u8,     // +0x1d
    pub pad1e: [u8; 2],
}

#[repr(C)]
pub struct Deployer {
    pub pad00: [u64; 14],
    pub user: User, // +0x70
}

#[repr(C)]
pub struct Dex {
    pub infos: Vec<PerpInfo>,     // +0x00
    pub pad18: [u64; 7],          // +0x18
    pub pdi: usize,               // +0x50
    pub pad58: [u64; 100],        // +0x58
    pub deployed: Option<String>, // +0x378
    pub pad390: [u64; 34],        // +0x390
    pub deployer: Box<Deployer>,  // +0x4a0
    pub pad4a8: [u64; 12],        // +0x4a8
    pub pad508: u8,
    pub mode: u8, // +0x509
}

impl Dex {
    fn info(&self, asset: usize) -> &PerpInfo {
        let (pdi, index) = (asset / 10_000, asset % 10_000);
        (if pdi == self.pdi {
            self.infos.get(index)
        } else {
            None
        })
        .unwrap()
    }

    fn is_deployer(&self, user: &User) -> bool {
        self.pdi < 110 && self.deployed.is_some() && self.deployer.is(*user)
    }

    fn assets(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.infos.len()).map(|index| self.pdi * 10_000 + index)
    }
}

pub mod deployer {
    use super::{Deployer, User};
    impl Deployer {
        pub fn is(&self, user: User) -> bool {
            self.user == user
        }
    }
}
unsafe extern "Rust" {
    fn amount(dex: &Dex, user: &User, what: u32, mode: u8) -> i64;
}
use rayon::prelude::*;
type Row = (User, Vec<(usize, u64)>);
#[repr(C)]
pub struct Input {
    other: [u32; 1],
    tag: u8,
    tail: [u8; 3],
    user: User,
}
#[repr(C)]
pub struct Flags {
    pad: [u8; 0x148],
    a: bool,
    b: bool,
}
#[repr(C)]
pub struct Ctx<'a> {
    flags: &'a Flags,
    dexes: &'a Vec<Dex>,
    kind: &'a u8,
}
#[inline(always)]
fn transform(user: &User, i: &Input, ctx: &Ctx) -> Option<Row> {
    if if i.tag == 4 {
        ctx.flags.a
    } else {
        (i.tag < 2) | ctx.flags.b
    } {
        return None;
    }
    let held: Vec<_> = ctx
        .dexes
        .iter()
        .filter_map(|dex| {
            if *ctx.kind == 2 && dex.is_deployer(user) {
                return None;
            }
            if dex.assets().any(|asset| !dex.info(asset).only_isolated) {
                return None;
            }
            let held = unsafe { amount(dex, &{ *user }, 4, dex.mode) };
            (held > 0).then_some((dex.pdi, held as u64))
        })
        .collect();
    if held.is_empty() {
        None
    } else {
        Some((*user, held))
    }
}
#[inline(never)]
fn collect_scan(iter: impl ParallelIterator<Item = Row>) -> Vec<Row> {
    iter.collect()
}
#[unsafe(no_mangle)]
pub fn scan(input: &indexmap::IndexMap<Input, [u64; 7]>, context: &Ctx) -> Vec<Row> {
    collect_scan(
        input
            .par_keys()
            .filter_map(move |k| transform(&{ k.user }, k, context)),
    )
}
