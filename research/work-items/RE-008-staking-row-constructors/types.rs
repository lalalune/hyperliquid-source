// SPDX-License-Identifier: MIT
// RE-008. Layout probes only. A separate crate supplies the shared sort instances.
#![allow(dead_code)]
pub mod l1_map;
pub use l1_map::L1Map;
#[derive(PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct Time(std::num::NonZeroI32, Clock);
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Clock(u32, u32);
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct User([u8; 20]);
pub struct Withdrawal {
    user: User,
    wei: u64,
}
pub type Queue = L1Map<Time, Vec<Withdrawal>>;
pub struct UserDelegation {
    locked_until: Time,
    wei: u64,
}
const _: () = assert!(size_of::<(User, UserDelegation)>() == 48);
const _: () = assert!(size_of::<(User, Inner)>() == 56);
const _: () = assert!(size_of::<(Time, Vec<Withdrawal>)>() == 40);
const _: () = assert!(size_of::<Withdrawal>() == 32);
pub type Inner = L1Map<User, UserDelegation>;
pub type Accounts = L1Map<User, Inner>;
pub fn by_time(rows: Vec<(Time, Vec<Withdrawal>)>) -> Option<Queue> {
    Queue::from_unique_rows(rows)
}
pub fn by_user(rows: Vec<(User, Inner)>) -> Option<Accounts> {
    Accounts::from_unique_rows(rows)
}
