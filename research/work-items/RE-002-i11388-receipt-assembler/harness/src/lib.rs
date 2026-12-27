//! Model of the node #115 receipt assembler at 0x171f7e0 (848 bytes). Several types follow reth and alloy (MIT OR Apache-2.0).
//! Layouts are taken from the target's loads and stores; see the packet README.

use bytes::Bytes;
pub use ext::{from_eth, Converted, EthErr};

/// Signer recovery in its own module, so rustc may place it in another CGU.
pub mod signer {
    use super::{RecoveryError, Tx};

    #[inline(never)]
    pub(crate) fn recover(tx: &Tx) -> Result<[u8; 20], RecoveryError> {
        let t = std::hint::black_box(tx);
        if t.0[0] == 0 {
            Err(RecoveryError { source: None })
        } else {
            let mut a = [0u8; 20];
            a[..8].copy_from_slice(&t.0[1].to_le_bytes());
            Ok(a)
        }
    }
}
use signer::recover;

#[path = "../z_forks/reth-rpc-eth-types/src/utils.rs"]
pub mod utils;

/// 80-byte log row: topics Vec at +0, Bytes at +0x18 (vtable first), address at +0x38.
pub struct Log {
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Bytes,
}

/// 40-byte receipt row: logs Vec at +0, cumulative gas at +0x18, two tag bytes at +0x20.
pub struct Receipt {
    pub tx_type: u8,
    pub success: bool,
    pub cumulative_gas_used: u64,
    pub logs: Vec<Log>,
}

/// 0x78-byte metadata copied whole. In this declaration order rustc puts the
/// two options first, the ordinal at +0x40 and the block number at +0x68,
/// the offsets the #115 caller packs (RE-011 receipt selection).
#[derive(Clone, Copy)]
pub struct Meta {
    pub tx_hash: [u8; 32],
    pub index: u64,
    pub block_hash: [u8; 32],
    pub block_number: u64,
    pub base_fee: Option<u64>,
    pub excess_blob_gas: Option<u64>,
    pub timestamp: u64,
}

pub struct Tx(pub [u64; 4]);

/// Option<Box<dyn Error>> error of signer recovery (pointer, vtable at +8/+0x10 of the result).
pub struct RecoveryError {
    pub source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

/// Signer plus borrowed transaction: pointer at +0, 20-byte signer at +8.
pub struct Recovered<'a> {
    pub signer: [u8; 20],
    pub inner: &'a Tx,
}

/// Builder input passed by pointer to 0x16c1830. Declared in this order, rustc
/// places meta at +0, the receipt at +0x78, the recovered pair at +0xa0, gas at
/// +0xc0 and the log index at +0xc8; field stores follow declaration order.
pub struct Input<'a> {
    pub receipt: Receipt,
    pub tx: Recovered<'a>,
    pub gas_used: u64,
    pub next_log_index: usize,
    pub meta: Meta,
}

/// 16-byte aligned optional parameter block; None is a 16-byte zero tag.
pub struct BlobParams {
    pub target_blob_count: u64,
    pub max_blob_count: u64,
    pub update_fraction: u128,
    pub min_blob_fee: u128,
    pub max_blobs_per_tx: u64,
    pub blob_base_cost: u64,
}

/// Output object; its first field is a 16-byte-tagged option, so the Err
/// niche is the 128-bit value 2 at +0 (`movq $2, (out)` and `movq $0, 8(out)`).
#[repr(C)]
pub struct RpcReceipt {
    pub blob_gas_price: Option<u128>,
    pub rest: [u64; 60],
}

pub type HostErr = Converted;

#[inline(never)]
fn build(input: Input<'_>, blob: Option<BlobParams>) -> Result<RpcReceipt, HostErr> {
    std::hint::black_box(&blob);
    let mut rest = [0u64; 60];
    rest[0] = input.gas_used;
    rest[1] = input.next_log_index as u64;
    rest[2] = input.meta.index;
    let blob_gas_price = Some(input.meta.index as u128);
    std::mem::forget(std::hint::black_box(input));
    Ok(RpcReceipt { blob_gas_price, rest })
}

#[inline(never)]
pub fn assemble(tx: &Tx, meta: Meta, receipt: Receipt, all_receipts: &[Receipt]) -> Result<RpcReceipt, HostErr> {
    let signer = recover(tx).map_err(|_| EthErr::InvalidSignature)?;
    let (gas_used, next_log_index) = utils::calculate_gas_used_and_next_log_index(meta.index, all_receipts);
    let gas_used = receipt.cumulative_gas_used.saturating_sub(gas_used);
    build(
        Input {
            receipt,
            tx: Recovered { signer, inner: tx },
            gas_used,
            next_log_index,
            meta,
        },
        None,
    )
}

/// Keeps the two direct callees address-taken so their ABI is not rewritten.
pub static CALLEES: (fn(&Tx) -> Result<[u8; 20], RecoveryError>, fn(Input<'_>, Option<BlobParams>) -> Result<RpcReceipt, HostErr>) = (recover, build);

const _: () = {
    assert!(std::mem::size_of::<Meta>() == 0x78);
    assert!(std::mem::offset_of!(Meta, index) == 0x40);
    assert!(std::mem::offset_of!(Meta, block_number) == 0x68);
    assert!(std::mem::size_of::<Receipt>() == 0x28);
    assert!(std::mem::offset_of!(Receipt, cumulative_gas_used) == 0x18);
    assert!(std::mem::size_of::<Log>() == 0x50);
    assert!(std::mem::offset_of!(Input<'static>, meta) == 0);
    assert!(std::mem::offset_of!(Input<'static>, receipt) == 0x78);
    assert!(std::mem::offset_of!(Input<'static>, tx) == 0xa0);
    assert!(std::mem::offset_of!(Input<'static>, gas_used) == 0xc0);
    assert!(std::mem::offset_of!(Input<'static>, next_log_index) == 0xc8);
};
