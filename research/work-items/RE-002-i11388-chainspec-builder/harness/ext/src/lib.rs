//! Out-of-crate stand-ins for the two callees node #115 reaches through the GOT:
//! the genesis header maker (slot 0x64ec230 -> 0x5bcd9f0) and the header hash
//! (slot 0x64df880 -> 0x1426dc0). Only the Rust ABI matters: a hidden result
//! pointer plus argument pointers. They are never executed.

#[no_mangle]
#[inline(never)]
pub fn chainspec_make_genesis_header(out: &mut [u64; 96], genesis: *const u8, forks: *const u8) {
    out[0] = genesis as u64 ^ forks as u64;
}

#[no_mangle]
#[inline(never)]
pub fn chainspec_hash_slow(header: *const u8) -> [u8; 32] {
    [header as u8; 32]
}
