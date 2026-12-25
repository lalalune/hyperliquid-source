//! RE-011 #3922. Clone a live REVM transaction before changing its gas limit.
use revm_context::TxEnv;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(not(plain_vec))]
#[inline(always)]
fn live<T>(v: &[T]) {
    // SAFETY: a live slice stays within one allocation of at most isize::MAX bytes.
    unsafe {
        std::hint::assert_unchecked(
            size_of::<T>() == 0 || v.len() <= isize::MAX as usize / size_of::<T>(),
        );
    }
}
#[inline(always)]
fn copy_rows<T: Clone>(v: &Vec<T>) -> Vec<T> {
    #[cfg(not(plain_vec))]
    live(v);
    v.clone()
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<TxEnv>() == 0x120);
    assert!(offset_of!(TxEnv, gas_priority_fee) == 0);
    assert!(offset_of!(TxEnv, chain_id) == 0x20);
    assert!(offset_of!(TxEnv, data) == 0x30);
    assert!(offset_of!(TxEnv, gas_price) == 0x50);
    assert!(offset_of!(TxEnv, value) == 0x60);
    assert!(offset_of!(TxEnv, max_fee_per_blob_gas) == 0x80);
    assert!(offset_of!(TxEnv, access_list) == 0x90);
    assert!(offset_of!(TxEnv, blob_hashes) == 0xa8);
    assert!(offset_of!(TxEnv, authorization_list) == 0xc0);
    assert!(offset_of!(TxEnv, gas_limit) == 0xd8);
    assert!(offset_of!(TxEnv, nonce) == 0xe0);
    assert!(offset_of!(TxEnv, caller) == 0xe8);
    assert!(offset_of!(TxEnv, kind) == 0xfc);
    assert!(offset_of!(TxEnv, tx_type) == 0x111);
};

#[inline(never)]
fn tx_clone(v: &TxEnv) -> TxEnv {
    TxEnv {
        tx_type: v.tx_type,
        caller: v.caller,
        gas_limit: v.gas_limit,
        gas_price: v.gas_price,
        kind: v.kind,
        value: v.value,
        data: v.data.clone(),
        nonce: v.nonce,
        // Match derived Clone on the options, including the absent cases.
        chain_id: v.chain_id.clone(),
        access_list: v.access_list.clone(),
        gas_priority_fee: v.gas_priority_fee.clone(),
        blob_hashes: copy_rows(&v.blob_hashes),
        max_fee_per_blob_gas: v.max_fee_per_blob_gas,
        authorization_list: copy_rows(&v.authorization_list),
    }
}

#[inline(never)]
pub fn retry(tx: &TxEnv, gas: u64) -> TxEnv {
    let mut attempt = tx_clone(tx);
    attempt.gas_limit = gas;
    attempt
}

fn main() {
    black_box(retry as *const ());
}
