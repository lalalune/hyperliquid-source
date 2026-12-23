#![allow(dead_code)]
//! Layout model of the #115 Exchange fields these helpers read (project-authored, MIT).
use indexmap::IndexMap;
pub use primitive_types::H160 as Address;

#[repr(C)]
pub struct UserState(pub [u64; 15]);
#[repr(C)]
pub struct SpotUser(pub [u64; 10]);
#[repr(C)]
pub struct Clearinghouse {
    pub head: [u64; 12],
    pub user_states: IndexMap<Address, UserState>,
    pub tail: [u8; 0x510 - 0x60 - 0x48],
}
/// `A` stands for the part of the state whose size differs between the two #115 layouts.
#[repr(C)]
pub struct Exchange<A> {
    pub head: [u8; 0x3f0],
    pub spot_users: IndexMap<Address, SpotUser>,
    pub mid: [u8; 0x7c0 - 0x438],
    pub aux: A,
    pub clearinghouses: Vec<Clearinghouse>,
}
