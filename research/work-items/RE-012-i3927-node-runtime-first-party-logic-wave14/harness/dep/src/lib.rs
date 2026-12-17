#![forbid(unsafe_code)]

use parking_lot::{Mutex, RwLock};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::num::NonZeroUsize;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, LazyLock};
use std::time::Instant;

pub struct ConnState {
    pub count: usize,
    pub blocked: bool,
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct Arg1(pub [u64; 4]);
impl Drop for Arg1 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("a1");
        }
        black_box(&self.0);
    }
}

pub struct Arg2(pub [u64; 4]);
impl Drop for Arg2 {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("a2");
        }
        black_box(&self.0);
    }
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Tag607 {
    A = 0,
    B = 1,
}

impl fmt::Display for Tag607 {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("gossip")
    }
}

pub struct UnwindDrop(pub u64);
impl Drop for UnwindDrop {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("ud");
        }
        black_box(&self.0);
    }
}

pub struct Logger176 {
    pub v1: Vec<u8>,
    pub v2: Vec<u8>,
    pub v3: Vec<u8>,
    pub u1: UnwindDrop,
    pub u2: UnwindDrop,
    pub rest: [u64; 11],
}

impl Logger176 {
    #[inline(never)]
    pub fn new(name: &str) -> Self {
        if black_box(false) {
            panic!("new");
        }
        black_box(name);
        Self {
            v1: Vec::new(),
            v2: Vec::new(),
            v3: Vec::new(),
            u1: UnwindDrop(0),
            u2: UnwindDrop(0),
            rest: [0; 11],
        }
    }
}

#[inline(never)]
pub fn touch_arcs(
    a: Arc<RwLock<L1Map<Ipv4Addr, ConnState>>>,
    b: Arc<Arg1>,
    c: Arc<Arg2>,
) {
    drop(a);
    drop(b);
    drop(c);
}

#[repr(C)]
pub struct StaticConfigStub {
    pub home_dir: String,
    pub cham_dir: String,
    pub code_dir: String,
    pub aws_name: u8,
}

pub static STATIC_CONFIG: LazyLock<StaticConfigStub> = LazyLock::new(|| {
    black_box(StaticConfigStub {
        home_dir: String::new(),
        cham_dir: String::new(),
        code_dir: String::new(),
        aws_name: 0,
    })
});

#[inline(never)]
pub fn sample_one_in(divisor: NonZeroUsize) -> bool {
    black_box(divisor.get() == 1)
}

pub struct SamplesStub {
    pub raw: [u64; 29],
}

impl SamplesStub {
    #[inline(never)]
    pub fn drain(&mut self) {
        if black_box(false) {
            panic!("drain");
        }
        black_box(&mut self.raw);
    }
}

pub struct TrackingStub {
    pub origin: Instant,
    pub writer: AtomicU64,
    pub samples: Mutex<SamplesStub>,
}

#[inline(never)]
pub fn touch_static_config() -> u8 {
    STATIC_CONFIG.aws_name
}
