#[path = "node/src/consensus/mempool.rs"]
pub mod certified;
use backend::Hash;
use std::{
    collections::VecDeque,
    fmt::{self, Display, Formatter},
    hint::black_box,
};
type CertifiedHash = Hash;
use certified::Index;
#[repr(C)]
pub struct Store([usize; 4], Index);
#[repr(C)]
pub struct Context([usize; 20], Store);
#[repr(C)]
#[derive(Default)]
struct Level(Option<&'static str>, bool, bool, bool, bool, bool, bool);
unsafe extern "Rust" {
    fn log(level: Level, message: fmt::Arguments<'_>, src: &std::panic::Location<'_>);
}
// Only the Display boundary of this argument is identified.
struct Msg<'a>(fmt::Arguments<'a>);
impl Display for Msg<'_> {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        self.0.fmt(f)
    }
}
#[inline(always)]
fn level() -> Level {
    let mut lv = Level::default();
    lv.1 = true;
    lv
}
const LABEL: &str = "CONFIGURATION ERROR";
impl certified::Store for Store {
    fn index(&self) -> &Index {
        &self.1
    }
    #[inline(never)]
    fn search(ring: &VecDeque<(u64, Hash)>, key: &mut u64) -> Result<usize, usize> {
        // Keep the search boundary opaque to the caller, including the key slot.
        black_box(&mut *key);
        ring.binary_search_by_key(key, |p| p.0)
    }
    #[inline(never)]
    fn insert(&mut self, key: u64, h: Hash) {
        // Observe the arguments only. The FIFO mutation is a separate FDE.
        black_box((self, key, std::panic::Location::caller()));
        black_box(h);
    }
    #[inline(always)]
    fn conflict(&mut self, round: &u64, hash: &Hash, v: &Hash) {
        unsafe {
            log(
                level(),
                format_args!(
                    "{}",
                    Msg(format_args!(
                        "{}: Bad certified hashes for round={}: {} != {}",
                        LABEL, *round, *hash, *v
                    ))
                ),
                std::panic::Location::caller(),
            )
        }
    }
}
#[unsafe(no_mangle)]
pub fn observe(c: &mut Context, round: u64, hash: Hash) {
    certified::observe(&mut c.1, round, hash)
}

const _: () = {
    assert!(std::mem::offset_of!(Context, 1) == 0xa0);
    assert!(std::mem::offset_of!(Store, 1) == 0x20);
    assert!(std::mem::size_of::<(u64, Hash)>() == 40);
    assert!(std::mem::size_of::<Level>() == 24);
};
