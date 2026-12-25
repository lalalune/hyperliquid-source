//! Stand-ins for the crates below the configuration, reached through GOT slots in #115. MIT.
//! Names are descriptive. Bodies are opaque: only signatures, sizes and drops are used.
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::hint::black_box;
use std::num::NonZeroU64;
use std::panic::Location;
use std::sync::LazyLock;
use std::sync::atomic::AtomicBool;

unsafe extern "Rust" {
    fn id_drop(id: *mut LockId);
    fn part_drop(part: *mut u64);
}
/// Whether locks measure their waits.
pub static TIMING: AtomicBool = AtomicBool::new(true);

#[derive(Clone)]
pub enum Rows<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
#[derive(Clone, Copy)]
pub struct Warn(pub f64);
#[derive(Clone, Copy)]
pub struct Alert(pub f64);
/// Limits by name.
#[derive(Clone)]
pub struct Limits<T> { rows: Rows<&'static str, T> }
pub type Primary = Limits<Warn>;
pub type Secondary = Limits<Alert>;

#[repr(C)]
pub struct LockId([u64; 4], bool);
impl LockId {
    #[inline(never)]
    #[track_caller]
    pub fn new(name: String) -> Self {
        eprintln!("{name} {}", Location::caller());
        LockId(black_box([0; 4]), false)
    }
}
impl Drop for LockId {
    #[inline(never)]
    fn drop(&mut self) { unsafe { id_drop(self) } }
}

/// What a lock reports for reads or for writes.
pub struct Observers(NonZeroU64, Part, Part);
pub struct Part([u64; 42]);
impl Drop for Part {
    #[inline(never)]
    fn drop(&mut self) { unsafe { part_drop(&mut self.0[0]) } }
}
#[inline(never)]
pub fn observers(name: &str, read: bool, primary: Option<Primary>, secondary: Option<Secondary>) -> Observers {
    black_box((name, read));
    eprintln!("{name}");
    black_box((primary, secondary));
    Observers(black_box(NonZeroU64::MIN), black_box(Part([0; 42])), black_box(Part([0; 42])))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
impl fmt::Debug for Address {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("0x")?;
        f.debug_list().entries(self.0).finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Chain { Local, Testnet, Sandbox, Mainnet }
pub struct ChainConfig { pub roots: BTreeMap<Address, u64> }
static CONFIGS: [LazyLock<ChainConfig>; 2] = [const { LazyLock::new(|| ChainConfig { roots: black_box(BTreeMap::new()) }) }; 2];
impl Chain {
    #[inline(never)]
    pub fn config(self) -> &'static ChainConfig { &CONFIGS[black_box(self as usize) & 1] }
}

pub struct Host { pub name: String, pub public_ip: String }
#[inline(never)]
pub fn host() -> Host { Host { name: black_box(String::new()), public_ip: black_box(String::new()) } }

/// Options of a critical message.
#[derive(Default)]
pub struct Options { a: Option<u64>, b: u32, c: bool, d: bool }
#[inline(never)]
pub fn crit(options: Options, text: fmt::Arguments, at: &'static Location<'static>) { black_box((&options, text, at)); }
