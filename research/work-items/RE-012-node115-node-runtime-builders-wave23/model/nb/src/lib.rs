//! node 115 functions 0x5a70c20, 0x5a70cc0, 0x5a70d60 (record builders) and 0x5a70f30 (log writer).
//! The builders take a fresh nonce, fill one record and hand it by value to the signer, returning its
//! result through the caller's return slot. All four live in a library crate because node 115 calls
//! them through GOT slots (external linkage keeps the return-slot pointer in rax).
use up::*;

#[inline(never)]
pub fn mk_c4(b: bool, x: u64, y: u64) -> Out {
    let n = next_nonce();
    sign(Act { a: 1, nonce: n, inner: Inner { pay: Pay { flag: Flag { b: b as u8 } }, tag: 0xc4, one: 1, z: [0; 3], x, nonce2: n }, y, t: None, b2: b as u8 })
}

#[inline(never)]
pub fn mk_c3(b: bool, x: u64, y: u64) -> Out {
    let n = next_nonce();
    sign(Act { a: 1, nonce: n, inner: Inner { pay: Pay { flag: Flag { b: b as u8 } }, tag: 0xc3, one: 1, z: [0; 3], x, nonce2: n }, y, t: None, b2: b as u8 })
}

#[inline(never)]
pub fn mk_a8(b: bool, addr: [u8; 20], x: u64, d: bool, y: u64) -> Out {
    let pay = Pay { peer: Peer { addr, c: b as u8, d: d as u8 } };
    let n = next_nonce();
    sign(Act { a: 1, nonce: n, inner: Inner { pay, tag: 0xa8, one: 1, z: [0; 3], x, nonce2: n }, y, t: None, b2: b as u8 })
}

/// 0x5a70f30. std::fmt::format is called directly: format! wraps the call in a block whose String move
/// keeps the capacity in a register, which node 115 does not (scratch build, 213 bytes differ).
#[inline(never)]
pub fn log_writer(name: &str) -> Wr {
    let path = std::fmt::format(format_args!("node_logs{}/{}", String::new(), name));
    wrap(open(&path))
}
