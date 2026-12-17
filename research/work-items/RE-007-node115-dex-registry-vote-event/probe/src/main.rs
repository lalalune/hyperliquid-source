//! Clean-room rebuild of node 115 FDE 0x2c02dd0 (691 B, issue 3920): an l1/dex_registry action step that rejects an
//! amount >= 922337203685477580 (Err 0x154 carrying it), calls the bridge vote step 0x44d7b10 through the GOT
//! (state +0xba0, request, context, state +0x3f08, by-value copy of the 12-byte field at state +0x60), returns its
//! error, returns Ok when it yields None, else takes the first clearinghouse (Err 0x156 unwrap), builds a 0xb0-byte
//! event (amount / 1e6, request +0x20, clearinghouse +0x4c0 / 1e6) and hands vec![request user], the +0x60 value,
//! the 32-byte hash and the event to the sink at state +0xb9b (GOT 0x3fbb2a0). Offsets, constants and call shapes
//! are read from the target disassembly; names and types are invented (MIT).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use support::*;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Ch { _p0: [u8; 0x4c0], pub px: u64, _p1: [u8; 0x510 - 0x4c8] }
#[repr(C)]
pub struct St { _z: Flag, _a: [u64; 11], pub time: Time, _b: [u8; 0x7c0 - 0x6c], pub chs: Vec<Ch>, _c: [u8; 0xb9b - 0x7d8], pub sink: Sink,
  _d: [u8; 4], pub bridge: Bridge, _e: [u8; 0x3f08 - 0xba8], pub cfg: Cfg }
/// The state is not Freeze in the target (the first-callee argument at +0x60 is copied); cfg neg_freeze_state: plain state.
#[cfg(not(neg_freeze_state))]
type Flag = std::cell::Cell<u64>;
#[cfg(neg_freeze_state)]
type Flag = u64;
pub const MAX_AMT: u64 = 922337203685477580;
#[inline(never)]
pub fn dexreg_vote(st: &St, ctx: &Ctx, req: &Req) -> Result<(), L1Error> {
    if !(req.amt < MAX_AMT) { return Err(L1Error::Amt(req.amt)); }
    let Some(h) = vote_step(&st.bridge, req, ctx, &st.cfg, st.time)? else { return Ok(()); };
    let a = req.amt as f64 / 1e6;
    let n = req.f20;
    let ch = st.chs.first().ok_or(L1Error::NoCh).unwrap();
    let ev = Ev::V0 { a, n, b: ch.px as f64 / 1e6 };
    st.sink.emit(vec![req.user], st.time, h, ev);
    Ok(())
}
fn main() {
    let f: fn(&St, &Ctx, &Req) -> Result<(), L1Error> = std::hint::black_box(dexreg_vote);
    let p: (&St, &Ctx, &Req) = std::hint::black_box(no_inputs());
    let _ = std::hint::black_box(f(p.0, p.1, p.2));
}
fn no_inputs() -> (&'static St, &'static Ctx, &'static Req) { panic!() }
