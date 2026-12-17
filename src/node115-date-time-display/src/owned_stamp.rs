#![no_std]
extern crate alloc;

use alloc::boxed::Box;
use parse_message::Kind;

/// Message-only serde_json error layout on the measured x86-64 toolchain.
/// None of the seven timestamp messages has a line/column suffix.
#[repr(C)]
pub struct StampError {
    pub code: u64,
    pub message: Box<str>,
    pub line: usize,
    pub column: usize,
}

const _: () = assert!(core::mem::size_of::<StampError>() == 40);

/// 0x15b1080 through slot 0x64e14f0, restricted to valid parse kinds.
#[unsafe(no_mangle)]
pub fn foundation_stamp_error(kind: Kind) -> Box<StampError> {
    Box::new(StampError {
        code: 0,
        message: kind.message().into_boxed_str(),
        line: 0,
        column: 0,
    })
}

/// 0x15711c0. The address in the error arm is valid while the box lives.
#[unsafe(no_mangle)]
pub fn foundation_owned_stamp(out: &mut [u8; 16], text: &str) -> Option<Box<StampError>> {
    match fixed_items::parse(text) {
        Ok(stamp) => {
            out[4..].copy_from_slice(&stamp);
            out[..4].fill(0);
            None
        }
        Err(k) => {
            let owner = foundation_stamp_error(Kind::ALL[k as usize]);
            let address = core::ptr::from_ref(&*owner).addr();
            out[8..].copy_from_slice(&address.to_le_bytes());
            out[..4].copy_from_slice(&1u32.to_le_bytes());
            Some(owner)
        }
    }
}
