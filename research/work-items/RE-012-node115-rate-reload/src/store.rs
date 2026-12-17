//! The observed JSON store. `load` stands in for 0x50dd140, which is not claimed.
use net_utils::rate_config::{LogFields, MultiplierStore};
use node115_base::time::{NaiveDateTime, modified_time, utc_now};
use std::{fmt, fs, hint::black_box, path::Path};

#[derive(serde::Serialize, serde::Deserialize)]
struct AlertConfig {
    bucket_limit_mult_threshold: u64,
}

pub struct Json;

#[inline(never)]
#[track_caller]
fn load(path: &str) -> anyhow::Result<u64> {
    let text = fs::read_to_string(path)?;
    let config: AlertConfig = serde_json::from_str(&text)?;
    black_box(std::panic::Location::caller());
    Ok(config.bucket_limit_mult_threshold)
}

impl MultiplierStore for Json {
    type Error = anyhow::Error;
    fn now(&self) -> NaiveDateTime {
        utc_now()
    }
    fn is_file(&self, path: &str) -> bool {
        Path::new(path).is_file()
    }
    fn modified(&self, path: &str) -> anyhow::Result<NaiveDateTime> {
        modified_time(path)
    }
    #[inline(always)]
    #[track_caller]
    fn load(&self, path: &str) -> anyhow::Result<u64> {
        load(path)
    }
    #[inline(always)]
    #[track_caller]
    fn report_with(&self, fields: LogFields, message: fmt::Arguments<'_>) {
        rate_reload::report(fields, message);
    }
    fn write_default(&self, path: &str, value: u64) -> anyhow::Result<()> {
        let config = AlertConfig {
            bucket_limit_mult_threshold: value,
        };
        fs::write(path, serde_json::to_vec_pretty(&config)?)?;
        Ok(())
    }
    fn report(&self, message: fmt::Arguments<'_>) {
        rate_reload::report(LogFields::default(), message);
    }
}
