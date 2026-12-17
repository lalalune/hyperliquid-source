#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Minimal `#![forbid(unsafe_code)]` external `l1` crate boundary defining the
//! node #115 `Clearinghouse` stride (`0x510`) and field offsets used by
//! `Exchange::check_hip3_clearinghouse_asset` (`0x2bee530`, `0x54c9810`, `0x54c9950`).

#[repr(C)]
pub struct Hip3SchemaName {
    pub name: String,
}

#[repr(C)]
pub struct AssetMeta {
    pub name: String,
    pub _pad: [u8; 8],
}

#[repr(C)]
pub struct Clearinghouse {
    pub metas: Vec<AssetMeta>,
    pub _pad0: [u8; 0x50 - 24],
    pub pdi: usize,
    pub field_58: usize,
    pub user_states: [u8; 0x148 - 0x60],
    pub field_148: [u8; 0x378 - 0x148],
    pub kind_niche: i64,
    pub _pad1: [u8; 0x468 - 0x380],
    pub flag_468: u8,
    pub flag_469: u8,
    pub _pad4: [u8; 0x4a0 - 0x46a],
    pub schema: Box<Hip3SchemaName>,
    pub _pad5: [u8; 0x4c8 - 0x4a8],
    pub field_4c8: [u64; 2],
    pub _pad6: [u8; 0x510 - 0x4d8],
}
