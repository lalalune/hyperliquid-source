#![allow(dead_code)]
#[repr(C)]
pub struct State {
    pub context: Context,
    pub pad80: [u8; 0x740],
    pub dexs: Dexs,
    pub fees: Fees,
    pub pad7e8: [u8; 0x180],
    pub rows: L1Map<User, Row>,
    pub pad988: [u8; 0x218],
    pub bridge: Bridge,
    pub padd70: [u8; 0x14],
    pub paused_override: bool,
    pub padd85: [u8; 0x2a55],
    pub paused: bool,
    pub pad37db: [u8; 0x72d],
    pub validators: Validators,
    pub pad3f18: [u8; 0x310],
    pub limits: i3925wb::gate::Limits,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(State, dexs) == 0x7c0);
    assert!(offset_of!(State, fees) == 0x7d8);
    assert!(offset_of!(State, rows) == 0x968);
    assert!(offset_of!(State, bridge) == 0xba0);
    assert!(offset_of!(State, paused_override) == 0xd84);
    assert!(offset_of!(State, paused) == 0x37da);
    assert!(offset_of!(State, validators) == 0x3f08);
    assert!(offset_of!(State, limits) == 0x4228);
    assert!(offset_of!(State, limits.time) == 0x4294);
};
include!("body.rs");
