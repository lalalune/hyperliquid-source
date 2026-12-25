use base::{
    dirs::{self, AwsName, DIRS},
    sink::HeightLiner,
};
use chrono::Utc;
use std::{hint::black_box, thread};

#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    A,
    B,
    NonValidator,
}

/// Only the offset of the height, 0x28, is claimed.
#[repr(C)]
pub struct State {
    other: [u64; 5],
    height: u64,
}

/// Stand-in for 0x4e4a740.
#[inline(never)]
fn run_maybe_blocking<F: FnOnce() -> T, T>(f: F, blocking: bool) -> T {
    crate::opaque(&f as *const F as *const u8);
    black_box(blocking);
    f()
}

#[inline(never)]
fn write_state(state: &Box<State>, evm_dir: &&str, path: &str) -> (String, u64) {
    crate::opaque(path.as_ptr());
    (format!("{evm_dir}{path}"), state.height)
}

/// The result keeps the owned buffer and the height together, as in `RE-001-node115-nested-blocking-captures`.
fn save(state: &Box<State>, evm_dir: &str, path: &str, blocking: bool) -> (String, u64) {
    run_maybe_blocking(|| write_state(state, &evm_dir, path), blocking)
}

/// Another user, so that the flag stays an argument.
#[inline(never)]
pub fn save_other(state: &Box<State>, path: &str, blocking: bool) {
    save(state, "/tmp/other", path, blocking);
    crate::opaque(path.as_ptr());
}

/// The body of the thread at 0x5614960.
#[inline(never)]
fn upload(path: &str, key: String) {
    crate::opaque(path.as_ptr());
    black_box(key);
}

fn upload_checkpoint(state: &Box<State>, run: &str) {
    let Some(profile) = dirs::aws_profile() else { return };
    let path = "/tmp/abci_checkpoint.rmp";
    save(state, "/tmp/abci_checkpoint_evm_db", path, true);
    let chain = AwsName(DIRS.chain);
    let key = format!("{profile}/hyperliquid/abci_checkpoints/{chain}/{run}.lz4");
    thread::spawn(move || upload(path, key));
}

#[inline(never)]
pub fn replica_line(mode: Mode, state: &Box<State>) -> HeightLiner {
    let run = Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    if mode != Mode::NonValidator {
        upload_checkpoint(state, &run);
        dirs::arguments();
    }
    HeightLiner::new(&run, "replica_cmds", state.height, mode != Mode::NonValidator)
}
