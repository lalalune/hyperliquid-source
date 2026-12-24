//! Out-of-crate stand-ins for the callees node #115 reaches through the GOT. Only the Rust ABI
//! matters (hidden result pointer plus argument pointers). They are never executed.

#[no_mangle]
#[inline(never)]
pub fn chainspec_named_from_id(id: u64) -> u64 {
    if id == 1 || id == 999 { id } else { 0 }
}

#[no_mangle]
#[inline(never)]
pub fn chainspec_shanghai_activated(out: &mut [u64; 118], builder: &mut [u64; 118]) {
    out[0] = builder[0];
}

#[no_mangle]
#[inline(never)]
pub fn chainspec_build(out: &mut [u64; 270], builder: &mut [u64; 118]) {
    out[0] = builder[0];
}

#[no_mangle]
#[inline(never)]
pub fn chainspec_hash_slow(header: *const u8) -> [u8; 32] {
    [header as u8; 32]
}
