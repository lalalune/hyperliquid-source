//! Independent pure-std Rust 1.95.0 reconstruction of 4 private-fork (z_forks)
//! Location-FDEs in Linux x86-64 hl-node #115:
//!   1. z_forks/reth-rpc-server-types src/result.rs:143:18 (0x5bda990..0x5bdaabd, 301 B)
//!   2. z_forks/revm-precompile src/kzg_point_evaluation/blst.rs:80:17 (0x5bee150..0x5bee22e, 222 B)
//!   3. z_forks/revm-precompile src/kzg_point_evaluation/blst.rs:80:17 (0x5bee3b0..0x5bee48e, 222 B)
//!   4. z_forks/reth-rpc-eth-types src/fee_history.rs:34:28 (0x2355610..0x23558f1, 737 B)
//!
//! Zero external crates.io dependencies. MIT licensed.

extern crate stubs;

use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
use std::sync::OnceLock;
use stubs::{ErrorObjectOwned, encode_prefixed, error_object_owned, to_raw_value};

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn blst_p2_uncompress(out: *mut BlstP2Affine, inp: *const u8) -> i32;
}

fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(layout);
        if f == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), f) }
        }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

// 1. z_forks/reth-rpc-server-types: src/result.rs:143:18 (0x5bda990..0x5bdaabd, 301 B)
#[inline(never)]
pub fn rpc_err<M: Into<String>>(code: i32, msg: M, data: Option<&[u8]>) -> ErrorObjectOwned {
    error_object_owned(
        code,
        msg.into(),
        data.map(|data| {
            to_raw_value(&encode_prefixed(data)).expect("serializing String can't fail")
        }),
    )
}

// 2 & 3. z_forks/revm-precompile: src/kzg_point_evaluation/blst.rs:80:17 (0x5bee150 & 0x5bee3b0, 222 B each)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BlstP2Affine([u64; 24]);

impl Default for BlstP2Affine {
    #[inline]
    fn default() -> Self {
        Self([0u64; 24])
    }
}

static TRUSTED_SETUP_TAU_G2: [u8; 96] = [
    0xb5, 0xbf, 0xd7, 0xdd, 0x8c, 0xde, 0xb1, 0x28, 0x84, 0x3b, 0xc2, 0x87, 0x23, 0x0a, 0xf3, 0x89,
    0x26, 0x18, 0x70, 0x75, 0xcb, 0xfb, 0xef, 0xa8, 0x10, 0x09, 0xa2, 0xce, 0x61, 0x5a, 0xc5, 0x3d,
    0x29, 0x14, 0xe5, 0x87, 0x0c, 0xb4, 0x52, 0xd2, 0xaf, 0xaa, 0xab, 0x24, 0xf3, 0x49, 0x9f, 0x72,
    0x18, 0x5c, 0xbf, 0xee, 0x53, 0x49, 0x27, 0x14, 0x73, 0x44, 0x29, 0xb7, 0xb3, 0x86, 0x08, 0xe2,
    0x39, 0x26, 0xc9, 0x11, 0xcc, 0xec, 0xea, 0xc9, 0xa3, 0x68, 0x51, 0x47, 0x7b, 0xa4, 0xc6, 0x0b,
    0x08, 0x70, 0x41, 0xde, 0x62, 0x10, 0x00, 0xed, 0xc9, 0x8e, 0xda, 0xda, 0x20, 0xc1, 0xde, 0xf2,
];

static G2_POINT_ONCE: OnceLock<BlstP2Affine> = OnceLock::new();

// 4. z_forks/reth-rpc-eth-types: src/fee_history.rs:34:28 (0x2355610..0x23558f1, 737 B)
#[repr(C)]
pub struct TxGasAndReward {
    pub reward: u128,
    pub gas_used: u64,
}

#[repr(C)]
pub struct Receipt {
    pub _pad0: [u64; 3],
    pub cumulative_gas_used: u64,
    pub _pad1: u64,
}

#[repr(C)]
pub struct Tx {
    pub tag: u128,
    pub _pad0: [u64; 6],
    pub gas_price: u128,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub _pad1: [u64; 28],
}

const _: () = assert!(std::mem::size_of::<Receipt>() == 0x28);
const _: () = assert!(std::mem::size_of::<Tx>() == 0x150);
const _: () = assert!(std::mem::size_of::<TxGasAndReward>() == 0x20);

impl Tx {
    #[inline]
    fn effective_tip_per_gas(&self, base_fee: u64) -> Option<u128> {
        let base_fee = base_fee as u128;
        let max_fee_per_gas = if self.tag == 0 {
            self.gas_price
        } else {
            self.max_fee_per_gas
        };
        if max_fee_per_gas < base_fee {
            return None;
        }
        let fee = max_fee_per_gas - base_fee;
        if self.tag >= 2 {
            Some(fee.min(self.max_priority_fee_per_gas))
        } else {
            Some(fee)
        }
    }
}

#[inline(never)]
pub fn collect_tx_gas_and_rewards(
    txs: &[Tx],
    receipts: &[Receipt],
    base_fee_per_gas: u64,
) -> Vec<TxGasAndReward> {
    txs.iter()
        .zip(receipts.iter())
        .scan(0u64, |last_gas_used, (tx, receipt)| {
            let gas_used = receipt.cumulative_gas_used - *last_gas_used;
            *last_gas_used = receipt.cumulative_gas_used;
            Some(TxGasAndReward {
                gas_used,
                reward: tx.effective_tip_per_gas(base_fee_per_gas).unwrap_or_default(),
            })
        })
        .collect()
}

fn main() {
    let _ = black_box(G2_POINT_ONCE.get_or_init(|| {
        let mut out = BlstP2Affine::default();
        let res = unsafe { blst_p2_uncompress(&mut out, TRUSTED_SETUP_TAU_G2.as_ptr()) };
        if res != 0 {
            panic!("Failed to deserialize trusted setup G2 point");
        }
        out
    }));
    let f1: fn(i32, String, Option<&[u8]>) -> ErrorObjectOwned = rpc_err;
    black_box(f1);
    let f2: fn(&[Tx], &[Receipt], u64) -> Vec<TxGasAndReward> = collect_tx_gas_and_rewards;
    black_box(f2);
}
