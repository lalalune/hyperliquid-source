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
include!("clearinghouses.rs");
fn main() {
    let f: fn(&St, &Ctx, &Req) -> Result<(), L1Error> = std::hint::black_box(dexreg_vote);
    let p: (&St, &Ctx, &Req) = std::hint::black_box(no_inputs());
    let _ = std::hint::black_box(f(p.0, p.1, p.2));
}
fn no_inputs() -> (&'static St, &'static Ctx, &'static Req) { panic!() }

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> St {
        St {
            _z: Default::default(),
            _a: [0; 11],
            time: Time { d: 1, s: 2, f: 3 },
            _b: [0; 0x7c0 - 0x6c],
            chs: Vec::new(),
            _c: [0; 0xb9b - 0x7d8],
            sink: Sink(0),
            _d: [0; 4],
            bridge: Bridge { x: 0 },
            _e: [0; 0x3f08 - 0xba8],
            cfg: Cfg { x: 0 },
        }
    }

    fn request(amt: u64) -> Req {
        Req {
            _p: [0; 4],
            f20: 1,
            amt,
            user: [2; 20],
        }
    }

    #[test]
    fn threshold_precedes_bridge_failure() {
        let mut st = empty();
        // Force Err from the ABI stand-in to distinguish the two paths.
        st.bridge.x = 3;
        let ctx = Ctx { x: 0 };
        assert!(matches!(
            dexreg_vote(&st, &ctx, &request(922337203685477579)),
            Err(L1Error::Small(1, 2))
        ));
        for amount in [922337203685477580, u64::MAX] {
            assert!(matches!(dexreg_vote(&st, &ctx, &request(amount)),
                             Err(L1Error::Amt(value)) if value == amount));
        }
    }

    #[test]
    fn none_skips_empty_clearinghouse() {
        assert!(dexreg_vote(&empty(), &Ctx { x: 0 }, &request(1)).is_ok());
    }

    #[test]
    #[should_panic(expected = "NoCh")]
    fn some_needs_first_clearinghouse() {
        let _ = dexreg_vote(&empty(), &Ctx { x: 1 }, &request(1));
    }
}
