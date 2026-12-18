#![allow(dead_code)]
#[path = "l1_map.rs"]
mod base;
use base::L1Map;
use std::collections::btree_map;
use std::fmt::Debug;

macro_rules! layout {
    ($($name:ident: $ty:ty),+) => {$(
        #[derive(Debug)]
        struct $name($ty);
    )+};
}
layout!(LevelKey: u64, LevelA: [u64;16], LevelB: [i64;16],
        OrderId: u64, DataA: [u64;27], DataB: [i64;27],
        Address: [u8;20], User: [u64;11], Validator: [u8;20], Record: [u8;42],
        Priority: [u64;2], Index: u64, Issue: u64, Quoted: String,
        BorrowedId: &'static OrderId, Client: &'static u128,
        BookA: &'static DataA, BookB: &'static DataB, OrderKey: &'static u64,
        Account: &'static Address, Tracker: &'static User);
macro_rules! probe {
    ($key:ty, $value:ty, $map:ty) => {
        std::hint::black_box((
            <$map as Debug>::fmt as *const (),
            <btree_map::Iter<$key, $value> as Iterator>::next as *const (),
        ));
    };
}
fn main() {
    probe!(LevelKey, LevelA, &L1Map<LevelKey, LevelA>);
    probe!(LevelKey, LevelB, &L1Map<LevelKey, LevelB>);
    probe!(OrderId, DataA, &L1Map<OrderId, DataA>);
    probe!(OrderId, DataB, &L1Map<OrderId, DataB>);
    probe!(Address, User, &L1Map<Address, User>);
    probe!(Validator, Record, L1Map<Validator, Record>);
    probe!(Priority, Index, L1Map<Priority, Index>);
    probe!(Issue, Quoted, L1Map<Issue, Quoted>);
    probe!(BorrowedId, Client, L1Map<BorrowedId, Client>);
    probe!(Index, BookA, L1Map<Index, BookA>);
    probe!(Index, BookB, L1Map<Index, BookB>);
    probe!(Client, BorrowedId, L1Map<Client, BorrowedId>);
    probe!(BorrowedId, OrderKey, L1Map<BorrowedId, OrderKey>);
    probe!(Account, Tracker, L1Map<Account, Tracker>);
}
