use std::hint::black_box;
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RocksDbShard {
    Exchange,
    Rpc,
    EvmState,
}

pub struct RocksDb {
    pub inner: u64,
}

pub struct Config {
    pub pad: [u64; 9],
    pub aws_name: u8,
}

pub static STATIC_CONFIG: LazyLock<Config> = LazyLock::new(|| {
    if black_box(false) {
        panic!("cfg");
    }
    Config { pad: black_box([0; 9]), aws_name: black_box(0) }
});

pub struct DhsWriter {
    pub name: String,
    pub rest: [u64; 19],
}

#[inline(never)]
pub fn home_relative(rel: &str) -> String {
    black_box(rel);
    if black_box(false) {
        panic!("hr");
    }
    String::new()
}

#[inline(never)]
pub fn dhs_writer_new(p: String) -> DhsWriter {
    black_box(&p);
    if black_box(false) {
        panic!("dw");
    }
    DhsWriter { name: p, rest: black_box([0; 19]) }
}
