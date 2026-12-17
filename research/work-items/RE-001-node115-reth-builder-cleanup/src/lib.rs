use std::collections::BTreeMap;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
// Layout witness for the optional prefix. Its nested cleanup is a boundary.
#[repr(C)]
pub struct Genesis {
    fee: Option<u128>,
    rest: [u64; 108],
}
unsafe extern "Rust" {
    fn release(g: &mut Genesis);
}
#[inline(never)]
fn dispose(g: &mut Genesis) {
    unsafe { release(g) }
}
impl Drop for Genesis {
    fn drop(&mut self) {
        dispose(self)
    }
}
#[repr(C)]
pub struct Forks {
    pub list: Vec<(Box<dyn std::fmt::Debug>, Condition)>,
    pub table: BTreeMap<&'static str, Condition>,
}
#[repr(C)]
pub struct Builder {
    genesis: Option<Genesis>,
    forks: Forks,
}
const _: () = assert!(std::mem::size_of::<Builder>() == 944);
#[no_mangle]
pub static DB: unsafe fn(*mut Builder) = std::ptr::drop_in_place;
#[no_mangle]
pub static DF: unsafe fn(*mut Forks) = std::ptr::drop_in_place;
unsafe extern "Rust" {
    fn apply(f: &mut Forks, key: u8, cond: &Condition);
}
// Adapted from RE-002-node115-dep-forks-reth-ethereum-forks-proof/chain.rs
// (MIT). The builder now owns both collections and uses generated drop glue.
pub enum Condition {
    Block(u64),
    Merge(Option<u64>, u64, [u64; 4]),
    Time(u64),
    Never,
}
#[inline(never)]
fn insert(f: &mut Forks, key: u8, c: Condition) {
    unsafe { apply(f, key, &c) }
}

// Each predecessor is an opaque Rust ABI boundary in the relocatable probe.
// The verifier checks how these compose through the target's GOT.
macro_rules! pair {
    ($name:ident, $prev:ident, $a:literal, $ca:expr, $b:literal, $cb:expr) => {
        #[unsafe(no_mangle)]
        pub fn $name(mut b: Builder) -> Builder {
            #[inline(always)]
            fn first(mut b: Builder) -> Builder {
                unsafe extern "Rust" {
                    fn $prev(b: Builder) -> Builder;
                }
                b = unsafe { $prev(b) };
                insert(&mut b.forks, $a, $ca);
                b
            }
            b = first(b);
            insert(&mut b.forks, $b, $cb);
            b
        }
    };
}
use Condition::*;
#[unsafe(no_mangle)]
pub fn pair0(mut b: Builder) -> Builder {
    #[inline(always)]
    fn first(mut b: Builder) -> Builder {
        insert(&mut b.forks, 0, Block(0));
        b
    }
    b = first(b);
    insert(&mut b.forks, 2, Block(0));
    b
}
pair!(pair1, prev0, 1, Block(0), 3, Block(0));
pair!(pair2, prev1, 4, Block(0), 5, Block(0));
pair!(pair3, prev2, 6, Block(0), 7, Block(0));
pair!(pair4, prev3, 8, Block(0), 9, Block(0));
pair!(pair5, prev4, 10, Block(0), 11, Block(0));
pair!(pair6, prev5, 12, Block(0), 13, Block(0));
pair!(pair7, prev6, 14, Merge(None, 0, [0; 4]), 15, Time(0));
const _: () = {
    assert!(std::mem::offset_of!(Builder, forks) == 0x380);
    assert!(std::mem::offset_of!(Forks, table) == 24);
    assert!(std::mem::size_of::<(Box<dyn std::fmt::Debug>, Condition)>() == 72);
};
