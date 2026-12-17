use std::collections::BTreeSet;
use std::sync::LazyLock;

pub type Address = [u8; 20];

static FALLBACK: LazyLock<BTreeSet<Address>> =
    LazyLock::new(|| std::hint::black_box(BTreeSet::new()));

#[inline(never)]
pub fn chain_config(chain: u8) -> &'static BTreeSet<Address> {
    std::hint::black_box(chain);
    &*FALLBACK
}

#[repr(u16)]
pub enum Err112 {
    V0([u8; 6]) = 0,
    V1([u128; 6]) = 1,
    VZero = 0xad,
    VMax = 0x1a1,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Dec16(pub [u32; 4]);

#[inline(never)]
pub fn scale_core(dec: &Dec16, mode: u8, digits: u8) -> Result<u64, Err112> {
    std::hint::black_box((dec, mode, digits));
    Ok(std::hint::black_box(1))
}
