#![forbid(unsafe_code)]
//! Field names of a two-field parameter record.

use std::hint::black_box;

/// Shape of the MessagePack reader error: nine variants, so Ok takes tag 9.
pub enum ReadError {
    Marker(Box<str>),
    Data(Box<str>),
    Type(u8),
    Range,
    Length(u32),
    Other(String),
    Syntax(String),
    Utf8(u64),
    Depth,
}

#[repr(u8)]
pub enum Field {
    DryRun,
    LatencyEmaJailThreshold,
    Ignore,
}

/// Target 0x483c4a0 (279 B).
#[inline(never)]
fn field_483c4a0(name: &[u8]) -> Result<Field, ReadError> {
    match name {
        b"dry_run" => Ok(Field::DryRun),
        b"latency_ema_jail_threshold" => Ok(Field::LatencyEmaJailThreshold),
        _ => Ok(Field::Ignore),
    }
}

#[inline(never)]
pub fn key(buffer: &[u8], len: u32, out: &mut Result<Field, ReadError>) {
    if let Some(name) = buffer.get(..len as usize) {
        *out = field_483c4a0(name);
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(key as fn(&[u8], u32, &mut Result<Field, ReadError>));
}
