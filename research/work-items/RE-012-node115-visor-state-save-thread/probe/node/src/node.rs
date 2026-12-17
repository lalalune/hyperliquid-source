//! The node #115 visor-state save thread at 0x5a39630.
use base::DailyLiner;
use std::{hint::black_box, sync::Arc, thread, time::Duration};

extern "Rust" {
    fn opaque(p: *const u8);
}

pub struct Runner(pub Vec<u64>, pub [u64; 3]);

impl Drop for Runner {
    fn drop(&mut self) {
        unsafe { opaque(self.0.as_ptr() as *const u8) };
    }
}

#[derive(Clone, Copy)]
pub struct VisorAbciState(pub [u64; 5], pub [u32; 6]);

impl Runner {
    /// Stand-in for 0x5648400.
    #[inline(never)]
    fn get_visor_state(&self, name: &str) -> VisorAbciState {
        unsafe { opaque(name.as_ptr().add(name.len())) };
        black_box(self);
        black_box(VisorAbciState([1; 5], [1; 6]))
    }
}

/// Stand-in for 0x5942870.
#[inline(never)]
fn data_path(name: &&str) -> String {
    unsafe { opaque(name.as_ptr()) };
    black_box(name).to_string()
}

/// 0x5942b40, inlined into the thread.
#[track_caller]
fn write_data<T>(name: &&str, item: &T) {
    let path = data_path(name);
    write(item, &path).unwrap();
}

#[inline(never)]
pub fn save_visor_state(runner: Arc<Runner>) {
    base::spawn_named("node save visor_abci_state", Box::new(move || {
        let mut liner = DailyLiner::new("visor_abci_states").into_hourly();
        loop {
            let state = runner.get_visor_state("get_visor_state");
            write_data(&"visor_abci_state", &state);
            write_line(&mut liner, &state);
            thread::sleep(Duration::from_secs(5));
        }
    }));
}

/// Other callers so that shared glue is not inlined into one caller.
#[inline(never)]
pub fn other(runner: Arc<Runner>, name: &&str) {
    let state = runner.get_visor_state("x");
    write_data(name, &state);
    black_box(runner);
    let mut liner = DailyLiner::new("other");
    write_line(&mut liner, &state);
}

/// Stand-in for 0x50de010.
#[track_caller]
#[inline(never)]
fn write<T>(item: &T, path: &str) -> Result<(), base::Error> {
    unsafe { opaque(path.as_ptr().add(path.len())) };
    black_box((item as *const T, std::panic::Location::caller()));
    if black_box(false) { Err(anyhow::anyhow!("no")) } else { Ok(()) }
}

/// Stand-in for 0x4e3fe00.
#[inline(never)]
fn write_line<T>(liner: &mut DailyLiner, item: &T) -> base::Stamp {
    unsafe { opaque(item as *const T as *const u8) };
    black_box(liner);
    black_box(base::Stamp { date: 0, secs: 1, frac: 2 })
}
