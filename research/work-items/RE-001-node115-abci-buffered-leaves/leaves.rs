use std::io::{BufWriter, Write};
type Stream = BufWriter<blake3::Hasher>;
#[repr(C)]
pub struct Node<'a> {
    tag: i64,
    stream: &'a mut Stream,
}

#[inline(always)]
fn emit(out: &mut Stream, value: &[u8]) {
    if let Err(e) = out.write_all(value) {
        eprintln!("hash error: {}", e);
    }
}

#[no_mangle]
pub fn store(out: &mut Stream, value: &str) {
    emit(out, &value.len().to_le_bytes());
    emit(out, value.as_bytes());
}

#[inline(always)]
fn visit<const N: usize>(bytes: [u8; N], dst: &mut Node) -> u8 {
    if dst.tag != i64::MIN {
        return 0;
    }
    emit(dst.stream, &bytes);
    4
}

macro_rules! scalar {
    ($f:ident, $t:ty) => {
        #[no_mangle]
        pub fn $f(x: &$t, dst: &mut Node) -> u8 {
            visit(x.to_le_bytes(), dst)
        }
    };
}
macro_rules! fixed {
    ($f:ident, $n:literal) => {
        #[no_mangle]
        pub fn $f(x: &[u8; $n], dst: &mut Node) -> u8 {
            visit(*x, dst)
        }
    };
}
scalar!(byte, u8);
scalar!(word, u32);
scalar!(wide, u64);
scalar!(real, f64);
fixed!(fixed16, 16);
fixed!(fixed20, 20);
fixed!(fixed32, 32);

#[no_mangle]
pub fn pair(value: &[[u8; 32]; 2], dst: &mut Node) -> u8 {
    let mut combined = [0; 64];
    combined[..32].copy_from_slice(&value[0]);
    combined[32..].copy_from_slice(&value[1]);
    visit(combined, dst)
}

use chrono::{DateTime, Datelike, NaiveDate, Utc};
#[no_mangle]
pub fn date(value: &NaiveDate, dst: &mut Node) -> u8 {
    visit(value.num_days_from_ce().to_le_bytes(), dst)
}
#[no_mangle]
pub fn time(value: &DateTime<Utc>, dst: &mut Node) -> u8 {
    if dst.tag != i64::MIN {
        return 0;
    }
    emit(dst.stream, &value.timestamp().to_le_bytes());
    emit(dst.stream, &value.timestamp_subsec_nanos().to_le_bytes());
    4
}
use std::sync::atomic::{AtomicUsize, Ordering};
#[repr(C)]
pub struct Cache {
    state: AtomicUsize,
    tag: u8,
    hash: [u8; 32],
}
#[repr(C)]
pub struct Record {
    fields: [u8; 0x300],
    cache: Cache,
}
#[inline(never)]
#[cold]
fn initialize(cell: &Cache, record: &Record) {
    std::hint::black_box((cell, record));
}
#[no_mangle]
pub fn cached(val: &Record, dst: &mut Node) -> u8 {
    if val.cache.state.load(Ordering::Acquire) != 2 {
        initialize(&val.cache, val);
    }
    visit(val.cache.hash, dst)
}
use std::sync::OnceLock;

#[repr(C)]
pub struct Payload<const N: usize> {
    fields: [u8; N],
    hash: OnceLock<[u8; 32]>,
}

// Opaque call boundaries. The payload and suffix extents model offsets only.
// No hash result from these stand-ins is a semantic witness.
impl Payload<216> {
    fn hash(&self) -> &[u8; 32] {
        self.hash
            .get_or_init(|| compute_0(&self.fields, self.fields[144..].try_into().unwrap(), 0))
    }
}

#[inline(never)]
#[no_mangle]
pub fn compute_0(fields: &[u8; 216], tail: &[u8; 72], tag: u8) -> [u8; 32] {
    std::hint::black_box((fields, tail, tag));
    std::hint::black_box([0; 32])
}

impl Payload<232> {
    fn hash(&self) -> &[u8; 32] {
        self.hash
            .get_or_init(|| compute_1(&self.fields, self.fields[160..].try_into().unwrap(), 1))
    }
}

#[inline(never)]

fn compute_1(fields: &[u8; 232], tail: &[u8; 72], tag: u8) -> [u8; 32] {
    std::hint::black_box((fields, tail, tag));
    std::hint::black_box([0; 32])
}

impl Payload<248> {
    fn hash(&self) -> &[u8; 32] {
        self.hash
            .get_or_init(|| compute_2(&self.fields, self.fields[176..].try_into().unwrap(), 2))
    }
}

#[inline(never)]

fn compute_2(fields: &[u8; 248], tail: &[u8; 72], tag: u8) -> [u8; 32] {
    std::hint::black_box((fields, tail, tag));
    std::hint::black_box([0; 32])
}

impl Payload<280> {
    fn hash(&self) -> &[u8; 32] {
        self.hash
            .get_or_init(|| compute_3(&self.fields, self.fields[208..].try_into().unwrap(), 3))
    }
}

#[inline(never)]

fn compute_3(fields: &[u8; 280], tail: &[u8; 72], tag: u8) -> [u8; 32] {
    std::hint::black_box((fields, tail, tag));
    std::hint::black_box([0; 32])
}

impl Payload<264> {
    fn hash(&self) -> &[u8; 32] {
        self.hash
            .get_or_init(|| compute_4(&self.fields, self.fields[192..].try_into().unwrap(), 4))
    }
}

#[inline(never)]

fn compute_4(fields: &[u8; 264], tail: &[u8; 72], tag: u8) -> [u8; 32] {
    std::hint::black_box((fields, tail, tag));
    std::hint::black_box([0; 32])
}
#[repr(u64)]
pub enum State {
    A(u64, Payload<216>),
    B(u64, Payload<232>),
    C(u64, Payload<248>),
    D(u64, Payload<280>),
    E(u64, Payload<264>),
}

#[inline(never)]
fn resolve(s: &State) -> &[u8; 32] {
    match s {
        State::A(_, a) => a.hash(),
        State::B(_, b) => b.hash(),
        State::C(_, c) => c.hash(),
        State::D(_, d) => d.hash(),
        State::E(_, e) => e.hash(),
    }
}
#[no_mangle]
pub fn from_variant(data: &State, dst: &mut Node) -> u8 {
    visit(*resolve(data), dst)
}

#[repr(C, packed(4))]
pub struct PackedTime {
    date_and_seconds: u64,
    nanos: u32,
}

#[no_mangle]
pub fn packed_time(value: &PackedTime, dst: &mut Node) -> u8 {
    let pair = value.date_and_seconds;
    let nanos = value.nanos;
    let out = &mut *dst.stream;
    let seconds = (pair >> 32) as i64;
    if dst.tag != i64::MIN {
        return 0;
    }

    let date = pair as i32;
    let mut years = (date >> 13) - 1;
    let mut correction = 0;
    // Move negative years forward by whole Gregorian cycles.
    if years < 0 {
        let cycles = -years / 400 + 1;
        years += 400 * cycles;
        correction -= 146097 * cycles;
    }
    let quad = (1461 * years) >> 2;
    let centuries = years / 100;
    let ordinal = (date >> 4) & 511;
    let days = quad - centuries + (centuries >> 2) + correction + ordinal;
    let timestamp = seconds + i64::from(days - 719163) * 86400;
    emit(out, &timestamp.to_le_bytes());
    emit(out, &nanos.to_le_bytes());
    4
}
// Compile-only ABI control. A variable tag prevents constant propagation
// across the four private call boundaries. No target window is claimed here.
pub fn uncached(value: &State, tag: u8) -> [u8; 32] {
    match value {
        State::A(_, a) => compute_0(&a.fields, a.fields[144..].try_into().unwrap(), tag),
        State::B(_, a) => compute_1(&a.fields, a.fields[160..].try_into().unwrap(), tag),
        State::C(_, a) => compute_2(&a.fields, a.fields[176..].try_into().unwrap(), tag),
        State::D(_, a) => compute_3(&a.fields, a.fields[208..].try_into().unwrap(), tag),
        State::E(_, a) => compute_4(&a.fields, a.fields[192..].try_into().unwrap(), tag),
    }
}
