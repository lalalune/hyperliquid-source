#![allow(dead_code)]
#[repr(C)]
pub struct State {
    pub context: Context,
    pub pad80: [u8; 0x12b0],
    pub dexs: Dexs,
    pub fees: Fees,
    pub pad1358: [u8; 0x180],
    pub rows: L1Map<User, Row>,
    pub pad14f8: [u8; 0x218],
    pub bridge: Bridge,
    pub pad18e0: [u8; 0x14],
    pub paused_override: bool,
    pub pad18f5: [u8; 0x2a55],
    pub paused: bool,
    pub pad434b: [u8; 0x72d],
    pub validators: Validators,
    pub pad4a88: [u8; 0x310],
    pub limits: i3925wb::gate::Limits,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(State, dexs) == 0x1330);
    assert!(offset_of!(State, fees) == 0x1348);
    assert!(offset_of!(State, rows) == 0x14d8);
    assert!(offset_of!(State, bridge) == 0x1710);
    assert!(offset_of!(State, paused_override) == 0x18f4);
    assert!(offset_of!(State, paused) == 0x434a);
    assert!(offset_of!(State, validators) == 0x4a78);
    assert!(offset_of!(State, limits) == 0x4d98);
    assert!(offset_of!(State, limits.time) == 0x4e04);
};
include!("../../l/src/body.rs");
