//! Start of the visor time-lock alerters, node #115 0x5a69e60.
use crate::kind::{Chain, Mode, VisorKind};
use base::{Error, anyhow::anyhow, config::CONFIG, fu, thread};
use std::{fmt::format, hint::black_box, panic::Location};

/// Stand-in for 0x50dad90, which reads an optional flag from a file.
#[inline(never)]
#[track_caller]
fn read_flag(path: &str) -> Result<Option<bool>, Error> {
    let caller = Location::caller();
    let text = std::fs::read_to_string(path).map_err(|err| anyhow!("{path} {caller}: {err}"))?;
    Ok(text.parse().ok())
}

/// Stand-in for 0x5a69c10.
#[inline(never)]
fn directory(visor: VisorKind) -> String {
    let dir = format!("{}/hyperliquid_data/{}", CONFIG.home, visor);
    base::report!(&visor, "could not create directory {dir}");
    dir
}

/// Numbers of the local time-lock files, in the order of the numeric listing. The collecting call is 0x5961a30.
fn local_numbers(visor: VisorKind) -> Result<Vec<u64>, Error> {
    let dir = directory(visor);
    let suffix = ".json";
    let files = fu::sorted_files(&dir)?;
    Ok(fu::numeric_paths(files, &dir, suffix)
        .into_iter()
        .filter_map(|file| file.strip_suffix(suffix)?.parse().ok())
        .collect())
}

fn active_file(visor: VisorKind) -> String {
    format!("{}/active", directory(visor))
}

fn active_index(visor: VisorKind) -> Result<u64, Error> {
    Ok(fu::read_to_string(&active_file(visor))?.parse::<u64>()?)
}

/// Stand-in for the monitor. Only its captured values are claimed.
#[inline(never)]
fn monitor(chain: Chain, visor: VisorKind, last: u64, active: u64) {
    black_box((chain, visor, last, active));
    base::report!(&visor, "monitor {last} {active}");
}

/// Starts one supervised alerter thread for each visor kind, unless the flag file turns them off.
pub fn spawn_alerters(chain: Chain, mode: &Mode) {
    let path = format!("{}/hyperliquid_data/spawn_visor_time_lock_alerter", CONFIG.home);
    let enabled = read_flag(&path).unwrap_or_default();
    if !enabled.unwrap_or(chain == Chain::C3 && *mode != Mode::M2) {
        return;
    }
    for visor in VisorKind::iter() {
        let last = local_numbers(visor)
            .and_then(|numbers| numbers.last().copied().ok_or_else(|| anyhow!("no local time lock files")))
            .unwrap_or_else(|err| {
                base::report!(&visor, "could not initialize time lock, starting at zero: {err}");
                0
            });
        let active = active_index(visor).unwrap_or_else(|err| {
            base::report!(&visor, "could not initialize active index, starting at zero: {err}");
            0
        });
        thread::supervise(
            &format(format_args!("{visor} time lock alerter")),
            Box::new(move || monitor(chain, visor, last, active)),
        );
    }
}

/// More users of the private functions, so that they stay shared.
#[inline(never)]
pub fn other_users(visor: VisorKind) -> (String, [Error; 3]) {
    let dir = directory(visor);
    black_box(read_flag(&dir).is_ok());
    let errors = [anyhow!("other"), "x".parse::<u64>().unwrap_err().into(), anyhow!("{dir}")];
    (dir, errors)
}
