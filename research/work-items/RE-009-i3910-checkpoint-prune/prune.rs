use anyhow::Result;
use std::sync::LazyLock;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited;
use limited::LimitedDisplay;
static CONFIG: LazyLock<String> = LazyLock::new(|| std::env::args().next().unwrap());
type Row = (String, u64);
extern "Rust" {
    fn read_rows(home: &String) -> Result<Vec<Row>>;
    fn now() -> chrono::NaiveDateTime;
    fn is_dir(path: &str) -> bool;
    fn remove(path: &&str, name: &str, delays: Option<&[f64]>) -> Result<()>;
}
#[inline(never)]
pub fn scan(home: &String) -> Result<Vec<Row>> {
    unsafe { read_rows(home) }
}
#[inline(never)]
pub fn retry(path: &&str, name: &str, delays: Option<&[f64]>) -> Result<()> {
    unsafe { remove(path, name, delays) }
}
#[inline(always)]
fn timestamp() -> impl std::fmt::Display {
    unsafe { now() }.format("%Y-%m-%dT%H:%M:%S%.3fZ")
}
#[no_mangle]
pub fn retain() {
    std::hint::black_box(retry as fn(&&str, &str, Option<&[f64]>) -> Result<()>);
}
#[no_mangle]
pub fn prune(home: &String, keep: usize) -> Result<()> {
    let mut rows = scan(home)?;
    #[cfg(not(local_sort))]
    order::order(&mut rows);
    #[cfg(local_sort)]
    rows.sort_by_key(|x| std::cmp::Reverse(x.1));
    let paths: Vec<_> = rows.into_iter().skip(keep).map(|x| x.0).collect();
    if paths.is_empty() {
        return Ok(());
    }
    print!(
        "{} WARN >>> {} @@ {}\n\n",
        timestamp(),
        CONFIG.as_str(),
        LimitedDisplay(format_args!(
            "pruning old evm state checkpoints: n_keep={}, first={:?}, last={:?}",
            keep,
            paths.first(),
            paths.last()
        ))
    );
    for p in paths {
        if unsafe { is_dir(&p) } {
            let _ = retry(&p.as_str(), "remove_dir", None);
        }
    }
    Ok(())
}
