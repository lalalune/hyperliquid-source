#![forbid(unsafe_code)]

use std::hint::black_box;
use tiny_keccak::{Hasher, Keccak};

#[inline(never)]
fn use_keccak_drv(data: &[u8], out: &mut [u8; 32]) {
    let mut k = Keccak::v256();
    k.update(data);
    k.finalize(out);
}

fn main() {
    black_box(wire::recover_signed_action_signer as *const ());
    black_box(wire::keep_drop_err1 as *const ());
    black_box(wire::keep_drop_err2 as *const ());
    black_box(sig::recover_address as *const ());
    black_box(sig::use_keccak_sig as *const ());
    black_box(use_keccak_drv as *const ());
}
