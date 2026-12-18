//! RE-011 #3922. Fork lookup and concrete hardfork name witness. MIT.
// Map and trait layout from RE-011-i3922-evm-rpc-rebuild-fork-lookup/candidate.rs.
// The trait models slot positions. A real vtable can contain supertrait pointers.
use std::collections::BTreeMap;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Condition {
    A([u64; 6]),
    B([u64; 6]),
    C([u64; 6]),
    D([u64; 6]),
    E([u64; 6]),
    F([u64; 6]),
}
// Slot positions express the observed vtable, not recovered method names.
pub trait ForkName {
    fn slot24(&self) {}
    fn slot32(&self) {}
    fn slot40(&self) {}
    fn name(&self) -> &str;
}
#[repr(C)]
pub struct ForkMap {
    pub prefix: [usize; 3],
    pub conditions: BTreeMap<&'static str, Condition>,
}
#[inline(never)]
#[unsafe(no_mangle)]
pub fn fork_lookup(map: &ForkMap, fork: Box<dyn ForkName>) -> Option<Condition> {
    map.conditions.get(fork.name()).copied()
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
const _: () = {
    assert!(size_of::<Option<Condition>>() == 56);
    assert!(std::mem::offset_of!(ForkMap, conditions) == 24);
    assert!(size_of::<Fork>() == 1);
};

fn main() {
    // Keep the pointer table addressable, as required for absolute entries.
    #[cfg(not(relative))]
    std::hint::black_box(&PTRS);
    std::hint::black_box(Fork::name as fn(&Fork) -> &str);
    std::hint::black_box(fork_lookup as fn(_, _) -> _);
}

// Private pointers refer exclusively to immutable string literals.
#[repr(transparent)]
struct Pointer(*const u8);
// SAFETY: each pointee has static lifetime and is never mutated.
unsafe impl Sync for Pointer {}
macro_rules! forks {
    ($($fork:ident),*) => {
        #[repr(u8)] #[derive(Clone,Copy)]
        pub enum Fork { $($fork),* }
        static PTRS: [Pointer;25] = [$(Pointer(stringify!($fork).as_ptr())),*];
        static SIZES: [usize;25] = [$(stringify!($fork).len()),*];
        impl ForkName for Fork {
            #[inline(never)]
            fn name(&self) -> &str {
                let i = *self as usize;
                let n = SIZES[i];
                // SAFETY: both arrays are generated from the same sequence of UTF-8
                // literals. The enum index selects the same literal in both arrays.
                unsafe {
                    std::str::from_utf8_unchecked(std::slice::from_raw_parts(PTRS[i].0, n))
                }
            }
        }
    }
}

forks!(
    Frontier,
    Homestead,
    Dao,
    Tangerine,
    SpuriousDragon,
    Byzantium,
    Constantinople,
    Petersburg,
    Istanbul,
    MuirGlacier,
    Berlin,
    London,
    ArrowGlacier,
    GrayGlacier,
    Paris,
    Shanghai,
    Cancun,
    Prague,
    Osaka,
    Bpo1,
    Bpo2,
    Bpo3,
    Bpo4,
    Bpo5,
    Amsterdam
);
