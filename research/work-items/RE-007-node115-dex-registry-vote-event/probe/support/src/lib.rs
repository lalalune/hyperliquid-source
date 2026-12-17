//! Stand-ins for the callees and types of RE-007-node115-dex-registry-vote-event (MIT). Only signatures, layouts and
//! whether a callee mutates its by-value event matter to the caller bytes.
#![forbid(unsafe_code)]
#[derive(Debug)]
#[repr(u16)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    Amt(u64) = 0x154,
    NoCh = 0x156,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    B2(Box<dyn core::any::Any>) = 0xf0,
    S3(String) = 0x100,
    Last = 0x1a1,
}
#[derive(Clone, Copy)]
pub struct Time { pub d: i32, pub s: u32, pub f: u32 }
pub struct Bridge { pub x: u64 }
pub struct Cfg { pub x: u64 }
pub struct Req { pub _p: [u64; 4], pub f20: u64, pub amt: u64, pub user: [u8; 20] }
pub struct Ctx { pub x: u64 }
pub struct Sink(pub u8);
/// 24-variant event, 0xb0 B, niche in the first word (variant 0 tag 0x8000000000000000, dataful variant 0x15).
/// Its drop glue is too big to inline, as in the target (0x2c97170). cfg neg_light_ev: only one variant owns heap data.
#[cfg(not(neg_light_ev))]
pub enum Ev {
    V0 { a: f64, n: u64, b: f64 }, V1(String), V2(Vec<u64>), V3(String, String), V4(u64), V5(Vec<[u8; 20]>), V6(String), V7(u64), V8(Vec<String>), V9(String),
    V10(u64), V11(String, u64), V12(Vec<u64>), V13(u64), V14(String), V15(Vec<u32>), V16(u64), V17(String), V18(Vec<u8>), V19(u64), V20(String),
    V21(String, [u64; 0x13]), V22(Vec<u64>), V23(u64),
}#[cfg(neg_light_ev)]
pub enum Ev { V0 { a: f64, n: u64, b: f64 }, V1(u64), V2(u64), V3(u64), V4(u64), V5(u64), V6(u64), V7(u64), V8(u64), V9(u64), V10(u64), V11(u64), V12(u64), V13(u64), V14(u64), V15(u64), V16(u64), V17(u64), V18(u64), V19(u64), V20(u64), V21(String, [u64; 0x13]), V22(u64), V23(u64) }

#[inline(never)]
pub fn vote_step(b: &Bridge, req: &Req, ctx: &Ctx, cfg: &Cfg, t: Time) -> Result<Option<[u8; 32]>, L1Error> {
    let k = std::hint::black_box((b.x, req.amt, ctx.x, cfg.x, t.d));
    if k.0 == 3 { return Err(L1Error::Small(1, 2)); }
    if k.1 == 7 { panic!() }
    Ok(if k.2 == 1 { Some([k.4 as u8; 32]) } else { None })
}
impl Sink {
    #[inline(never)]
    pub fn emit(&self, users: Vec<[u8; 20]>, t: Time, h: [u8; 32], ev: Ev) {
        // The sink consumes the event (drops it), so rustc does not deduce its by-value parameter read-only and the
        // caller keeps the copy into the argument slot. cfg neg_readonly_sink: the sink only reads the event.
        #[cfg(not(neg_readonly_sink))]
        { drop(users); drop(ev); std::hint::black_box((self.0, t.s, h)); }
        #[cfg(neg_readonly_sink)]
        std::hint::black_box((self.0, users, t.s, h, ev));
    }
}
