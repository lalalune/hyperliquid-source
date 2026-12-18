#![allow(dead_code)]
include!("../RE-001-node115-reth-genesis-drop/src/lib.rs");
use std::sync::Arc;
type Object = Box<dyn std::fmt::Debug>;
pub enum Condition {
    Block(u64),
    Merge(Option<u64>, u64, [u64; 4]),
    Time(u64),
    Never,
}
pub struct Forks {
    list: Vec<(Object, Condition)>,
    table: BTreeMap<&'static str, Condition>,
}
#[repr(u64, align(16))]
pub enum Fees {
    Fixed([u64; 5]),
    Variable(Vec<(Object, [u64; 4])>),
}
#[repr(C, align(16))]
struct Sealed {
    start: Option<u128>,
    prefix: [u64; 4],
    extra: Buffer,
    rest: [u64; 96],
}
pub struct Chain {
    g: Genesis,
    head: Sealed,
    forks: std::cell::UnsafeCell<Forks>,
    fees: Fees,
    pad: [u64; 24],
    more: Vec<[u64; 10]>,
    end: [u64; 11],
}
#[no_mangle]
pub static ARC: unsafe fn(*mut Arc<Chain>) = std::ptr::drop_in_place;
#[no_mangle]
pub static FEES: unsafe fn(*mut Fees) = std::ptr::drop_in_place;
#[no_mangle]
pub static FORKS: unsafe fn(*mut Forks) = std::ptr::drop_in_place;
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Chain>() == 0x870);
    assert!(offset_of!(Chain, g) == 0);
    assert!(offset_of!(Chain, head.extra) == 0x3c0);
    assert!(offset_of!(Chain, forks) == 0x710);
    assert!(offset_of!(Chain, fees) == 0x6e0);
    assert!(offset_of!(Chain, more) == 0x800);
};
