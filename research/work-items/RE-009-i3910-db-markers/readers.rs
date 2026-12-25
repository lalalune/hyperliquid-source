#![forbid(unsafe_code)]
use std::{fmt, hint::black_box};
#[derive(Debug)]
pub enum ReaderError {
    InvalidHeight(u64),
    DailyLimit(u64),
    Join(anyhow::Error),
    #[cfg(earlier_model)]
    RocksDb(String),
    #[cfg(not(earlier_model))]
    RocksDb(RocksError),
    Decode(String),
}

impl fmt::Display for ReaderError {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeight(h) => write!(f, "invalid block height: {h}"),
            Self::DailyLimit(limit) => {
                write!(f, "More than {limit} archived blocks queried in one day")
            }
            #[cfg(earlier_model)]
            Self::Join(error) => write!(f, "Tokio spawn_blocking join: {error}"),
            #[cfg(not(earlier_model))]
            Self::Join(error) => write!(f, "Tokio spawn_blocking join: {error:?}"),
            Self::RocksDb(error) => write!(f, "rocks db error: {error}"),
            Self::Decode(error) => write!(f, "could not deserialize db value: {error}"),
        }
    }
}

// Competing model with String payload, previously called a database error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DbWriteError {
    InvalidMarkerWrite(String),
    InvalidDataWrite(String),
}

#[inline(never)]
fn show_rmp(v: &rmp::encode::ValueWriteError) -> String {
    format!("{v:?}")
}
#[inline(never)]
fn show_db(v: &DbWriteError) -> String {
    format!("{v:?}")
}
#[inline(never)]
fn show_outer(error: &rmp_serde::encode::Error) -> String {
    format!("{:?}", *error)
}
fn main() {
    let v = black_box(rmp::encode::ValueWriteError::InvalidMarkerWrite(
        std::io::Error::other("marker"),
    ));
    black_box(show_rmp(&v));
    let d = black_box(DbWriteError::InvalidMarkerWrite(String::new()));
    black_box(show_db(&d));
    let r = black_box(ReaderError::InvalidHeight(1));
    black_box(show_outer(&rmp_serde::encode::Error::InvalidValueWrite(v)));
    black_box(format!("{r}"));
}

#[derive(Debug)]
pub struct RocksError {
    message: String,
}
impl fmt::Display for RocksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.message.fmt(f)
    }
}
