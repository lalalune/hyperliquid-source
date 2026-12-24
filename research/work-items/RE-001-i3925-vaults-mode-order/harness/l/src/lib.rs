#![allow(dead_code)]
mod map;
mod parts;
#[repr(C)]
pub struct State {
    pub context: Context,
    pub tables: Tables,
    pub pad480: [u8; 0x1f0],
    pub books: Books,
    pub other: Other,
    pub pad6e8: [u8; 0x330],
    pub rows: L1Map<User, Row>,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(State, tables) == 0x80);
    assert!(offset_of!(State, books) == 0x670);
    assert!(offset_of!(State, other) == 0x6c8);
    assert!(offset_of!(State, rows) == 0xa18);
};
include!("body.rs");
