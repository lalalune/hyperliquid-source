use std::sync::{Arc, LazyLock};

pub struct ChainSpec { pub chain_id: u64, pub pad: [u64; 7] }

#[inline(never)]
pub fn build(n: u8) -> Arc<ChainSpec> {
    let id = std::hint::black_box(n as u64 + 0x3dd);
    Arc::new(ChainSpec { chain_id: id, pad: [id; 7] })
}

static S7: LazyLock<Arc<ChainSpec>> = LazyLock::new(|| build(7));
static S8: LazyLock<Arc<ChainSpec>> = LazyLock::new(|| build(8));
static S9: LazyLock<Arc<ChainSpec>> = LazyLock::new(|| build(9));
static S10: LazyLock<Arc<ChainSpec>> = LazyLock::new(|| build(10));

#[derive(Clone, Copy)]
pub enum Net { A, B, C, D }

#[inline(never)]
pub fn chain_spec(n: Net) -> &'static Arc<ChainSpec> {
    match n {
        Net::A => &S7,
        Net::B => &S8,
        Net::C => &S9,
        Net::D => &S10,
    }
}

fn main() {
    let n: u8 = std::env::args().count() as u8;
    let net = match n % 4 { 0 => Net::A, 1 => Net::B, 2 => Net::C, _ => Net::D };
    println!("{}", chain_spec(std::hint::black_box(net)).chain_id);
}
