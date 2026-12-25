//! Plain types shared by the harness crates.
pub type User = [u8; 20];
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time(pub [u32; 3]);
#[repr(C)]
pub struct PeriodCounter { pub count: u64, pub last: Time }
