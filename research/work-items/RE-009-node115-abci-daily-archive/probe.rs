//! Daily archive owner. Static library code-generation probe only.
//! External operations sit behind unresolved Rust ABI boundaries. The
//! injected-I/O implementation in node115-abci supplies the runnable tests.
use anyhow::Result;
use deps::*;
use std::{fmt, sync::LazyLock};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod archive_marker;
mod checkpoint;
mod limited_display;
use archive_marker::TAR_COMPLETE_MARKER;
use checkpoint::CheckpointHome;
use limited_display::LimitedDisplay;

struct Quoted<T>(T);
impl<T: fmt::Debug> fmt::Display for Quoted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

extern "Rust" {
    fn scan_home(home: &CheckpointHome) -> Result<Vec<Row>>;
    fn program_name() -> String;
}

static PROGRAM: LazyLock<String> = LazyLock::new(|| unsafe { program_name() });
const PERIODIC: &str = "periodic_abci_state_statuses";

#[inline(never)]
pub fn scan(home: &CheckpointHome) -> Result<Vec<Row>> {
    unsafe { scan_home(home) }
}

#[inline(never)]
pub fn mark(dir: &String) {
    archive_marker::mark_directory(dir, touch);
}

#[inline(always)]
fn timestamp() -> impl fmt::Display {
    unsafe { now() }.format("%Y-%m-%dT%H:%M:%S%.3fZ")
}

// The missing-directory branch has an out-of-line formatter.
#[used]
static ERROR: fn(fmt::Arguments<'_>) -> anyhow::Error = anyhow::__private::format_err;

#[no_mangle]
pub fn archive(home: &CheckpointHome, day: Day) -> Result<Vec<String>> {
    let dir = format!("{}/{}", base(), day);
    if !unsafe { is_dir(&dir) } {
        return Err(anyhow::__private::format_err(format_args!(
            "periodic_abci_state_status_base_dir does not exist: {}",
            dir
        )));
    }
    let names = names(&dir)?;
    let mut rows = scan(home)?;
    order(&mut rows);
    let selected: Vec<_> = rows
        .iter()
        .filter(|r| names.contains(&r.height.to_string()))
        .collect();
    if selected.is_empty() {
        print!(
            "{} WARN >>> {} @@ {}\n\n",
            timestamp(),
            PROGRAM.as_str(),
            LimitedDisplay(format_args!("no evm state checkpoints to tar"))
        );
        return Ok(Vec::new());
    }
    let (first, last) = (
        selected.first().unwrap().height,
        selected.last().unwrap().height,
    );
    let temp = format!("/tmp/evm_state_checkpoints_{first}_{last}_{}.tar", unsafe {
        suffix()
    });
    let target = format!(
        "{}/data/daily_evm_checkpoints/{day}/{first}_{last}.tar",
        unsafe { &STATIC_CONFIG }.cham_dir
    );
    if unsafe { is_file(&target) } {
        print!(
            "{} WARN >>> {} @@ {} @@ [target_fln: {}]\n\n",
            timestamp(),
            PROGRAM.as_str(),
            LimitedDisplay(format_args!(
                "daily evm checkpoint tar already exists, skipping"
            )),
            LimitedDisplay(Quoted(&target))
        );
        return Ok(Vec::new());
    }

    let root = home.base();
    let members: Vec<_> = selected.iter().map(|r| r.height.to_string()).collect();
    let exclude = format!("--exclude=\"**/{}\"", TAR_COMPLETE_MARKER);
    let args: Vec<_> = ["tar", &exclude, "-C", &root, "-cf", &temp]
        .into_iter()
        .chain(members.iter().map(String::as_str))
        .collect();
    execute(join(&args)?)?;
    let _ = unsafe { ensure_parent(&target) }.ok();
    if unsafe { is_file(&target) } {
        let _ = unsafe { remove_file(&temp) }.ok();
    } else if unsafe { is_file(&temp) } {
        let _ = move_file(&temp, &target).ok();
    }
    for row in selected {
        mark(&row.dir);
    }
    Ok(members)
}

#[inline(always)]
fn base() -> String {
    format!("{}/data/{}", unsafe { &STATIC_CONFIG }.cham_dir, PERIODIC)
}

#[inline(always)]
fn execute(command: Prepared) -> Result<()> {
    unsafe { run(&command) }
}
