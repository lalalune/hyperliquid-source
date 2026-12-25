// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use std::{io, num::NonZeroI32};
#[repr(C)]
pub struct Writer<'a, 'b> {
    pub buf: &'a mut &'b mut dyn Sink,
    pub options: [u8; 3],
    pub named: bool,
}

#[derive(Debug)]
pub enum WriteError {
    Marker(io::Error),
    Data(io::Error),
}
#[derive(Debug)]
pub enum Error {
    Write(WriteError),
    Length,
    Depth,
    Unit,
    Syntax(String),
}
pub enum Marker {
    Small(u8),
    Byte,
    Short,
    Long,
    Wide,
}
impl From<WriteError> for Error {
    fn from(e: WriteError) -> Self {
        Self::Write(e)
    }
}

type Status = Result<(), Error>;

#[repr(C)]
pub struct Trial {
    pub rates: [[f64; 4]; 2],
    pub date: NonZeroI32,
}
#[repr(C)]
pub struct State {
    pub rates: [f64; 4],
    pub b: f64,
    pub trial: Option<Trial>,
    pub s: f64,
}
// Opaque backend. Only the caller of these six adapters is compared.
pub trait Sink {
    fn header(&mut self, n: u32, map: bool) -> Result<Marker, WriteError>;
    fn key(&mut self, k: &str) -> Result<(), WriteError>;
    fn scalar(&mut self, v: f64) -> Status;
    fn rates(&mut self, name: &str, v: &[f64; 4]) -> Status;
    fn trial(&mut self, t: &Trial) -> Status;
}
#[inline(never)]
fn map(w: &mut Writer, n: u32) -> Result<Marker, WriteError> {
    std::hint::black_box(w).buf.header(n, true)
}
#[inline(never)]
fn array(w: &mut Writer, n: u32) -> Result<Marker, WriteError> {
    std::hint::black_box(w).buf.header(n, false)
}
#[inline(never)]
fn key(w: &mut Writer, k: &str) -> Result<(), WriteError> {
    std::hint::black_box(w).buf.key(k)
}
#[inline(never)]
fn scalar(w: &mut Writer, v: f64) -> Status {
    std::hint::black_box(w).buf.scalar(v)
}
#[inline(never)]
fn rates(w: &mut Writer, name: &str, v: &[f64; 4]) -> Status {
    std::hint::black_box(w).buf.rates(name, v)
}
#[inline(never)]
fn trial(t: &Trial, w: &mut Writer) -> Status {
    std::hint::black_box(w).buf.trial(t)
}
fn empty(r: &[f64; 4]) -> bool {
    (r[0], r[1], r[2], r[3]) == (0., 0., 0., 0.)
}
#[inline(always)]
fn field(w: &mut Writer, k: &str) -> Status {
    if !w.named {
        return Ok(());
    }
    key(w, k)?;
    Ok(())
}
#[inline(always)]
fn write_rates(w: &mut Writer, k: &str, r: &[f64; 4]) -> Status {
    field(w, k)?;
    rates(w, "FeeRateMapSerde", &[r[0], r[1], r[2], r[3]])
}
#[inline(always)]
fn write_scalar(w: &mut Writer, k: &str, x: f64) -> Status {
    field(w, k)?;
    scalar(w, x)
}
#[inline(always)]
fn write_trial(w: &mut Writer, k: &str, x: &Option<Trial>) -> Status {
    field(w, k)?;
    match x {
        Some(t) => trial(t, w),
        None => Err(Error::Unit),
    }
}
#[inline(never)]
pub fn write_state(v: &State, w: &mut Writer) -> Status {
    let fields = (if empty(&v.rates) { 0 } else { 1 })
        + (if v.b == 0. { 0 } else { 1 })
        + (if v.trial.is_none() { 0 } else { 1 })
        + (if v.s == 0. { 0 } else { 1 });
    if w.named {
        map(w, fields)?;
    } else {
        array(w, fields)?;
    }
    if !empty(&v.rates) {
        write_rates(w, "r", &v.rates)?;
    }
    if v.b != 0. {
        write_scalar(w, "b", v.b)?;
    }
    if v.trial.is_some() {
        write_trial(w, "t", &v.trial)?;
    }
    if v.s != 0. {
        write_scalar(w, "s", v.s)?;
    }
    Ok(())
}
// Also export a dynamic caller to keep the string and length arguments live.
pub fn write_dynamic(w: &mut Writer, name: &str, v: &[f64; 4]) -> Status {
    key(w, name)?;
    rates(w, name, v)
}
