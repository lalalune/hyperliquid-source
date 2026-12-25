//! Out-of-crate stand-ins for the callees node #115 reaches through the GOT (and the
//! out-of-line range future). Only the Rust ABI matters; they are never executed.
#[no_mangle]
#[inline(never)]
pub fn fh_calc_next_block_base_fee(gas_used: u64, gas_limit: u64, base_fee: u64, d: u128, e: u128) -> u64 {
    (gas_used ^ gas_limit ^ base_fee) as u64 ^ (d ^ e) as u64
}
#[no_mangle]
#[inline(never)]
pub fn fh_next_block_excess_blob_gas(header: *const u8, params: *const u8) -> Option<u64> {
    if header == params { None } else { Some(header as u64) }
}
#[no_mangle]
#[inline(never)]
pub fn fh_chain_spec(chain: u32) -> *const u8 {
    chain as usize as *const u8
}
#[no_mangle]
#[inline(never)]
pub fn fh_into_rpc_err(e: *mut [u64; 12]) -> [u64; 15] {
    let mut o = [0u64; 15];
    o[0] = e as u64;
    o
}
#[no_mangle]
#[inline(never)]
pub fn fh_ext_lookup(ctx: *const u8, ext: *const u8) -> [u64; 18] {
    let mut o = [0u64; 18];
    o[0] = ctx as u64 ^ ext as u64;
    o
}
#[no_mangle]
#[inline(never)]
pub fn fh_ext_poll_range(f: *mut u8, cx: *mut u8) -> [u64; 12] {
    let mut o = [0u64; 12];
    o[0] = f as u64 ^ cx as u64;
    o
}
#[no_mangle]
#[inline(never)]
pub fn fh_ext_drop_range(f: *mut u8) {
    unsafe { *f = 0 }
}

/// Three table handles (0x78 bytes; dropped out of line by 0x29e4c10 in #115).
#[cfg(not(feature = "concrete_arc"))]
#[repr(C)]
pub struct Table {
    pub prefix: Vec<u8>,
    pub db: std::sync::Arc<dyn std::any::Any + Send + Sync>,
}

/// Round-5 variant: the layout of RE-008-node115-three-table-drop (prefix buffer, `Arc` of a
/// concrete store whose `drop_slow` is instantiated in this crate, kind byte).
#[cfg(feature = "concrete_arc")]
pub struct Table {
    pub prefix: Vec<u8>,
    pub db: std::sync::Arc<PersistentShardKvStore>,
    pub kind: DbKind,
}

#[cfg(feature = "concrete_arc")]
#[derive(Clone, Copy)]
pub enum DbKind {
    A,
    B,
    C,
}

/// Placeholder store payload; its size and contents do not reach the probed functions.
#[cfg(feature = "concrete_arc")]
pub struct PersistentShardKvStore {
    pub handle: [u64; 9],
}

#[cfg(feature = "concrete_arc")]
#[no_mangle]
#[inline(never)]
pub fn fh_store_close(p: *mut PersistentShardKvStore) {
    unsafe { (*p).handle[0] = 0 }
}

#[cfg(feature = "concrete_arc")]
impl Drop for PersistentShardKvStore {
    fn drop(&mut self) {
        fh_store_close(self)
    }
}

/// Instantiates `Arc::<PersistentShardKvStore>::drop_slow` here, so the probe crate calls it
/// through a GOT slot, as #115 calls 0x1697b60 through 0x64e20f0.
#[cfg(feature = "concrete_arc")]
pub fn release(a: std::sync::Arc<PersistentShardKvStore>) -> usize {
    let n = a.handle[0] as usize;
    drop(a);
    n
}

pub struct Tables {
    pub blocks: Table,
    pub receipts: Table,
    pub senders: Table,
}

