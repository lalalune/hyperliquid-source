//! Reconstruction of the L1 transaction hash at 0x421dc00 in Linux x86-64 node #115.
//! Names are ours; constants and control flow are read from the target.
use ethers_core::{abi::AbiEncode, utils::keccak256};
use rustc_hash::FxHasher;
use serde::Serialize;
use std::hash::Hasher;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The target only distinguishes values below 2, 2 and above 2.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

#[inline(never)]
fn write_named<T: Serialize>(buf: &mut Vec<u8>, v: &T) -> Result<(), rmp_serde::encode::Error> {
    rmp_serde::encode::write_named(buf, v)
}

fn to_vec_named<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut buf = Vec::new();
    write_named(&mut buf, v)?;
    Ok(buf)
}

/// Stands for 0x38d3100 (RE-001-i3914-utils-rmp-hash); not credited here.
#[inline(never)]
pub fn rmp_keccak<T: Serialize>(v: &T) -> [u8; 32] {
    let bytes = to_vec_named(v).unwrap();
    keccak256(&bytes)
}

/// Non-cryptographic stand-in: four FxHasher values with seeds 8, 88, 888 and 8888.
fn fast_hash(key: (u64, u64, u64)) -> [u8; 32] {
    let one = |seed| {
        let mut h = FxHasher::with_seed(seed);
        h.write_u64(key.0);
        h.write_u64(key.1);
        h.write_u64(key.2);
        h.finish()
    };
    let mut out = [0; 32];
    for (i, seed) in [8, 88, 888, 8888].into_iter().enumerate() {
        out[8 * i..8 * i + 8].copy_from_slice(&one(seed).to_be_bytes());
    }
    out
}

/// Writes a length byte and the big-endian digits of `n` without leading zeros,
/// or nothing if they do not fit. Returns the unwritten rest.
fn put(out: &mut [u8], n: u64) -> &mut [u8] {
    let be = n.to_be_bytes();
    let mut zeros = 8;
    for i in 0..8 {
        if be[i] != 0 {
            zeros = i;
            break;
        }
    }
    let digits = &be[zeros..];
    if out.len() < digits.len() + 1 {
        return out;
    }
    out[0] = digits.len() as u8;
    out[1..digits.len() + 1].copy_from_slice(digits);
    &mut out[digits.len() + 1..]
}

fn embed(hash: &mut [u8; 32], key: (u64, u64, u64)) {
    let out = put(&mut hash[10..], key.0);
    let out = put(out, key.1);
    put(out, key.2);
}

#[inline(never)]
pub fn a421dc00(chain: Chain, height: u64, index: u64, sub: u64) -> [u8; 32] {
    let fast = 'fast: {
        match chain {
            Chain::Local | Chain::Sandbox => true,
            Chain::Testnet => {
                if height > 419_854_900 {
                    break 'fast true;
                }
                false
            }
            Chain::Mainnet => height > 706_113_000,
        }
    };
    let mut hash = if fast {
        fast_hash((height, index, sub))
    } else if match chain {
        Chain::Local | Chain::Sandbox => true,
        Chain::Testnet => height >= 234_200_000,
        Chain::Mainnet => height > 221_740_000,
    } {
        rmp_keccak(&(height, index, sub))
    } else {
        let key = (height, index, sub);
        keccak256(key.encode())
    };
    embed(&mut hash, (height, index, sub));
    hash
}

fn main() {
    let c = black_box([Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet]);
    black_box(a421dc00(c[black_box(2)], black_box(1), black_box(2), black_box(3)));
    black_box(a421dc00(c[black_box(1)], black_box(1), black_box(2), black_box(3)));
    black_box(rmp_keccak(black_box(&(1u64, 2u64, 3u64))));
    let f: fn((u64, u64, u64)) -> Vec<u8> = <(u64, u64, u64) as AbiEncode>::encode;
    black_box(black_box(f)(black_box((1, 2, 3))));
}
