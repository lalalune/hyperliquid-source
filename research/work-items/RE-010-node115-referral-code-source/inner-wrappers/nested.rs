//! MIT. Compile-only ABI projection. First and Last constrain the error niche.
#![no_std]
extern crate alloc;
use alloc::string::String;

#[repr(C)]
pub struct Context {
    prefix: [u8; 0x7d8],
    referrals: u8,
}

#[repr(u16)]
pub enum Failure<'a> {
    First = 0,
    TooLong(&'a String) = 0x158,
    Last([u128; 6]) = 417,
}
#[repr(u8)]
pub enum Reply<'a> {
    Accepted = 14,
    Rejected(Failure<'a>) = 15,
}

extern "Rust" {
    fn register(
        state: &mut u8,
        user: &[u8; 20],
        code: &str,
        quota: u64,
        mode: u32,
    ) -> Result<(), Failure<'static>>;
}
/// # Safety
/// Object comparison only. Requires a compatible writer and real backing state.
#[no_mangle]
pub unsafe fn nested<'a>(code: &'a String, user: &[u8; 20], ctx: &mut Context) -> Reply<'a> {
    if code.len().min(101) == 101 {
        return Reply::Rejected(Failure::TooLong(code));
    }
    if let Err(e) = register(&mut ctx.referrals, user, code, 0, 0) {
        return Reply::Rejected(e);
    }
    Reply::Accepted
}
