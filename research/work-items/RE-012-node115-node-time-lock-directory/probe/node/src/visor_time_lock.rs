//! The node #115 time-lock directory at 0x5a69c10.
use base::{config::CONFIG, fu::ensure_dirs};
use std::hint::black_box;

#[derive(Debug, Clone, Copy)]
pub enum Visor {
    HlVisor,
    PublisherVisor,
}

impl Visor {
    fn directory_name(self) -> &'static str {
        match self {
            Visor::HlVisor => "visor_time_lock",
            Visor::PublisherVisor => "publisher_visor_time_lock",
        }
    }
}

/// Creates the directory if needed. A failure is only reported.
fn directory(visor: Visor) -> String {
    let dir = format!("{}/hyperliquid_data/{}", CONFIG.home, visor.directory_name());
    if let Err(err) = ensure_dirs(&dir) {
        base::report!(&visor, "could not create directory {dir}: {err}");
    }
    dir
}

/// Two callers in this module keep the private function out of line.
#[inline(never)]
pub fn first(visor: Visor, name: &str) -> usize {
    base::report!(&visor, "{name}");
    directory(visor).len()
}

#[inline(never)]
pub fn second(visor: Visor) -> usize {
    let dir = directory(visor);
    black_box(&dir);
    dir.len()
}
