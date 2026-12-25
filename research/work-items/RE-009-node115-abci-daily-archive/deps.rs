//! Cross-crate directory, ordering and quoting paths imported by the owner.
use anyhow::Result;
use std::{collections::BTreeSet, panic::Location, path::Path, sync::LazyLock};

mod evm_checkpoint;
mod liner_date;
mod renderer;
pub use evm_checkpoint::EvmCheckpointEntry as Row;
pub use liner_date::Day;
pub use renderer::Prepared;

// The accesses at 0x38c411c and 0x38c4128 require an 80-byte payload and
// the root String at +24. Nothing here depends on the remaining fields.
#[repr(C)]
pub struct Config {
    before: [u64; 3],
    pub cham_dir: String,
    after: [u64; 4],
}

const _: () = assert!(std::mem::size_of::<Config>() == 80);
const _: () = assert!(std::mem::offset_of!(Config, cham_dir) == 24);

#[inline(always)]
pub fn order(rows: &mut [Row]) {
    rows.sort_by_key(|x| x.height);
}

// Instantiate the long stable sort path in this crate.
pub fn sort(rows: &mut [Row]) {
    order(rows)
}

pub fn join(args: &[&str]) -> Result<Prepared> {
    Prepared::from_words(args)
}

pub fn names(dir: &str) -> Result<BTreeSet<String>> {
    let result = unsafe { list(dir) }?
        .into_iter()
        .map(|p| {
            Path::new(&p)
                .file_name()
                .and_then(|f| f.to_str())
                .unwrap_or(&p)
                .to_string()
        })
        .collect();
    Ok(result)
}

extern "Rust" {
    pub static STATIC_CONFIG: LazyLock<Config>;
    pub fn is_dir(dir: &str) -> bool;
    pub fn is_file(path: &str) -> bool;
    pub fn list(dir: &str) -> Result<BTreeSet<String>>;
    pub fn ensure_parent(path: &str) -> Result<()>;
    pub fn remove_file(path: &str) -> Result<bool>;
    pub fn suffix() -> u64;
    pub fn run(cmd: &Prepared) -> Result<()>;
    pub fn now() -> chrono::NaiveDateTime;
    fn move_file_at(source: &str, target: &str, loc: &'static Location<'static>) -> Result<()>;
    fn touch_at(path: &str, loc: &'static Location<'static>) -> Result<()>;
}

#[track_caller]
#[inline(never)]
pub fn move_file(source: &str, target: &str) -> Result<()> {
    unsafe { move_file_at(source, target, Location::caller()) }
}

#[track_caller]
#[inline(never)]
pub fn touch(path: &str) -> Result<()> {
    unsafe { touch_at(path, Location::caller()) }
}
