#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Clean-room rebuild of the node 115 dex_registry wrappers that register an asset on the
//! main clearinghouse (pdi 0) and commit the slot (issue 3920, MIT).

use l1::*;

#[repr(C)]
pub struct St {
    pub pad0: [u8; 0x60],
    pub ctx: Ctx,
    pub pad1: [u8; 0x7c0 - 0x70],
    pub chs: Chs,
    pub pad2: [u8; 0xb9a - 0x7d8],
    pub flag_b: u8,
    pub pad3: [u8; 0x3ac0 - 0xb9b],
    pub pds: Pds,
    pub pad4: [u8; 0x42ae - 0x3ad8],
    pub flag_a: bool,
    pub pad5: [u8; 0x10],
}

#[repr(C)]
pub struct St2 {
    pub pad0: [u8; 0x60],
    pub ctx: Ctx,
    pub pad1: [u8; 0x1330 - 0x70],
    pub chs: Chs,
    pub pad2: [u8; 0x170a - 0x1348],
    pub flag_b: u8,
    pub pad3: [u8; 0x4630 - 0x170b],
    pub pds: Pds,
    pub pad4: [u8; 0x4e1e - 0x4648],
    pub flag_a: bool,
    pub pad5: [u8; 0x10],
}

#[inline(never)]
pub fn register_main_asset_st1(st: &mut St, arg: RegArg) -> Result<(), L1Error> {
    let ctx = st.ctx;
    let meta = Meta { b: st.flag_b, a: st.flag_a.into() };
    let mut reg = Reg { pds: &mut st.pds, chs: &mut st.chs };
    Slot::existing(&mut reg, 0).register_asset(&ctx, arg, true, &meta)?.commit()?;
    Ok(())
}

#[inline(never)]
pub fn register_main_asset_st2(st: &mut St2, arg: RegArg) -> Result<(), L1Error> {
    let ctx = st.ctx;
    let meta = Meta { b: st.flag_b, a: st.flag_a.into() };
    let mut reg = Reg { pds: &mut st.pds, chs: &mut st.chs };
    Slot::existing(&mut reg, 0).register_asset(&ctx, arg, true, &meta)?.commit()?;
    Ok(())
}

fn main() {
    std::hint::black_box(register_main_asset_st1 as fn(&mut St, RegArg) -> Result<(), L1Error>);
    std::hint::black_box(register_main_asset_st2 as fn(&mut St2, RegArg) -> Result<(), L1Error>);
}
