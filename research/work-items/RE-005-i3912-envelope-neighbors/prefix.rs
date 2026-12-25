// SPDX-License-Identifier: MIT
// #3912, node #115. Compile this function only to unlinked objects.
// The body models the boundary of the recovery call. It never supplies keys.
use ethers_core::{types::{H160, U256}, utils::keccak256};
use status::Error;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Signature {
    r: U256,
    s: U256,
    v: u8,
}

unsafe extern "Rust" {
    safe fn recover(sig: &Signature, digest: [u8; 32]) -> anyhow::Result<H160>;
}

#[inline(always)]
fn signature(tail: &[u8]) -> Signature {
    Signature {
        r: U256::from_big_endian(&tail[..32]),
        s: U256::from_big_endian(&tail[32..64]),
        v: tail[64],
    }
}

#[inline(never)]
pub fn identify(bytes: &[u8]) -> Result<H160, Error> {
    if bytes.len() < 135 {
        return Err(Error::E138);
    }
    let body = bytes.get(..bytes.len() - 65).ok_or(Error::E139)?;
    let tail = &bytes[bytes.len() - 65..];
    let sig = signature(tail);
    let digest = keccak256(body);
    Ok(recover(&sig, digest).map_err(Error::E126)?)
}

fn main() {
    // Retain the shared error drop glue even for this one-method probe.
    std::hint::black_box(std::ptr::drop_in_place::<Error> as *const ());
    std::hint::black_box(identify as *const ());
}
