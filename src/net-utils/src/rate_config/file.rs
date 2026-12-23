//! JSON file used by the #115 IP limiter at 0x478429a.
//! The caller supplies the resolved node home and diagnostic sink.

use super::{LimitedDisplay, MultiplierStore, TrackedMultiplier};
use anyhow::{Result, anyhow, ensure};
use node115_base::{
    daily_liner::is_file,
    record_writer::ensure_dirs,
    registration::generated_name,
    time::{NaiveDateTime, modified_time, utc_now},
};
use serde::{Deserialize, Serialize};
use std::{fmt, fs, process::Command};

#[derive(Debug, Deserialize, Serialize)]
struct AlertConfig {
    bucket_limit_mult_threshold: u64,
}

/// The integer multiplier is independent of the floating-point alert setting.
pub struct IpConfigFile<'a, R> {
    home: &'a str,
    report: R,
}

/// Read the node's IP configuration, creating the default JSON if absent.
/// The home must already be resolved. Failed reads retain a diagnostic and
/// use 100 until a newer configuration loads successfully.
///
/// # Panics
/// A missing file cannot be initialized, as at 0x477df5a.
#[track_caller]
pub fn open<R: Fn(fmt::Arguments<'_>)>(
    home: &str,
    report: R,
) -> TrackedMultiplier<IpConfigFile<'_, R>> {
    let path = format!("{home}/file_mod_time_tracker/ip_rate_limiter_alert_config.json");
    TrackedMultiplier::open(path, IpConfigFile { home, report })
}

impl<R: Fn(fmt::Arguments<'_>)> MultiplierStore for IpConfigFile<'_, R> {
    type Error = anyhow::Error;

    fn now(&self) -> NaiveDateTime {
        utc_now()
    }

    fn is_file(&self, path: &str) -> bool {
        is_file(path)
    }

    fn modified(&self, path: &str) -> Result<NaiveDateTime> {
        // The same 0x15027d0 call precedes both initial and later reads.
        modified_time(path).map_err(anyhow::Error::msg)
    }

    fn load(&self, path: &str) -> Result<u64> {
        read_config(path).map(|config| config.bucket_limit_mult_threshold)
    }

    fn write_default(&self, path: &str, value: u64) -> Result<()> {
        let config = AlertConfig {
            bucket_limit_mult_threshold: value,
        };
        savep(&config, path, |bytes, path| {
            write_config(self.home, path, bytes)
        })
    }

    fn report(&self, message: fmt::Arguments<'_>) {
        (self.report)(message);
    }
}

// The normal tracker path ends in .json. The shared writer at 0x4773b90
// checks the null device before serialization and selects named MessagePack
// for a case-insensitive rmp extension. Both paths prepare the parent last.
#[inline(never)]
#[track_caller]
fn savep<T: Serialize>(
    value: &T,
    path: &str,
    stage: impl FnOnce(&[u8], &str) -> Result<()>,
) -> Result<()> {
    if path == "/dev/null" {
        return Ok(());
    }
    let bytes = if std::path::Path::new(path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rmp"))
    {
        rmp_serde::to_vec_named(value).map_err(|err| anyhow!("savep {path}: {err}"))?
    } else {
        serde_json::to_vec_pretty(value).map_err(|err| anyhow!("savep {path}: {err}"))?
    };
    ensure_dirs(path)?;
    stage(&bytes, path)
}

/// Persist an alert-config threshold through the `#115 0x4773b90` codec
/// selector (`savep`): returns `Ok(())` without serialization or directory
/// creation for `"/dev/null"`, encodes named MessagePack for a case-insensitive
/// `.rmp` final extension, encodes pretty JSON otherwise, prepares parent
/// directories via `ensure_dirs`, and hands the serialized bytes to `stage`.
#[track_caller]
pub fn save_alert_config(
    bucket_limit_mult_threshold: u64,
    path: &str,
    stage: impl FnOnce(&[u8], &str) -> Result<()>,
) -> Result<()> {
    let config = AlertConfig {
        bucket_limit_mult_threshold,
    };
    savep(&config, path, stage)
}

/// Persist an arbitrary `Serialize` payload through the `#115 0x4773b90` codec
/// selector (`savep`), exposing both codec error paths (`savep {path}: {err}`)
/// before parent-directory preparation.
#[track_caller]
pub fn save_payload<T: Serialize>(
    value: &T,
    path: &str,
    stage: impl FnOnce(&[u8], &str) -> Result<()>,
) -> Result<()> {
    savep(value, path, stage)
}

#[inline(never)]
#[track_caller]
fn read_config(path: &str) -> Result<AlertConfig> {
    // 0x1500c10 copies the resolved path. Both diagnostic adapters
    // receive the owned string, including its capacity word.
    let path = path.to_owned();
    ensure!(
        is_file(&path),
        "{}",
        LimitedDisplay(format_args!("missing file: {path}"))
    );
    let json = fs::read_to_string(&path).map_err(|err| anyhow!("read_to_string: {path}: {err}"))?;
    serde_json::from_str(&json).map_err(|err| anyhow!("serde_json::from_str: {path}: {err}"))
}

// 0x1502f90 prepends /tmp/ to the entire candidate on preparation failure.
// When neither parent is available the subsequent write tries the original.
fn temporary_path(home: &str, name: &str) -> String {
    let primary = format!("{home}/tmp/fu_write_string_to_file_tmp/{name}");
    if ensure_dirs(&primary).is_err() {
        let fallback = format!("/tmp/{primary}");
        if ensure_dirs(&fallback).is_ok() {
            return fallback;
        }
    }
    primary
}

fn write_config(home: &str, path: &str, bytes: &[u8]) -> Result<()> {
    ensure!(
        !fs::metadata(path).is_ok_and(|meta| meta.is_dir()),
        "write_bytes_to_file {path}: destination is a directory"
    );
    let name = generated_name(rand::random::<u32>(), utc_now());
    let tmp = temporary_path(home, &name);
    fs::write(&tmp, bytes).map_err(|err| anyhow!("write_bytes_to_file {tmp}, {path}: {err}"))?;
    let result = (|| -> Result<()> {
        ensure_dirs(path).map_err(anyhow::Error::msg)?;
        // The node dispatches mv through a shell. Pass the two paths as
        // separate arguments so home-directory text is always literal.
        fs::metadata(&tmp).map_err(|_| anyhow!("mv {tmp}"))?;
        let output = Command::new("mv").args(["--", &tmp, path]).output()?;
        ensure!(
            output.status.success(),
            "mv {tmp}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
#[path = "file_tests.rs"]
mod tests;
