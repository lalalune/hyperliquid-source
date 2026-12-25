#![forbid(unsafe_code)]
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct Bytes20([u8; 20]);

impl Serialize for Bytes20 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [b'0'; 42];
        text[1] = b'x';
        const HEX: &[u8] = b"0123456789abcdef";
        for (chunk, byte) in text[2..].chunks_exact_mut(2).zip(self.0) {
            chunk[0] = HEX[(byte >> 4) as usize];
            chunk[1] = HEX[(byte & 15) as usize];
        }
        s.serialize_str(std::str::from_utf8(&text).unwrap())
    }
}

#[derive(Serialize)]
struct Creator(Bytes20);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateVault {
    name: String,
    description: String,
    initial_usd: u64,
    nonce: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_usdc_fee: Option<u64>,
}

fn retain<T: Serialize>() {
    black_box(rmp_serde::to_vec_named::<T> as fn(&T) -> _);
}

fn main() {
    retain::<(Creator, CreateVault)>();
    retain::<(Creator, u64, u64)>();
    retain::<(u64, u64, u64, u64)>();
    retain::<Vec<Vec<u64>>>();
    retain::<Vec<(u32, u16, u8)>>();
    retain::<(u64, u32, u16, u8, u64)>();
    retain::<Vec<Creator>>();
}

#[cfg(test)]
mod tests;
