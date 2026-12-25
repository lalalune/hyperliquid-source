//! Rebuild of <&core::cell::OnceCell<FixedBytes<32>> as Debug>::fmt as node #115 has it (0x29afef0, 0x4350e00).
//! The &OnceCell impl is what derive(Debug) reaches for a OnceCell<B256> field.
//! const_hex::encode_ssse3 keeps its length argument in #115, so this crate gives the local
//! instance a second user with another length (FixedBytes<256> Debug). That is a build device.
use alloy_primitives::{Address, FixedBytes, B256};
use std::cell::OnceCell;
use std::fmt::{Debug, Formatter, Result};

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub fn once_cell_b256() -> *const () { <&OnceCell<B256> as Debug>::fmt as *const () }
pub static BLOOM: fn(&FixedBytes<256>, &mut Formatter<'_>) -> Result = <FixedBytes<256> as Debug>::fmt;
pub static ADDRESS: fn(&Address, &mut Formatter<'_>) -> Result = <Address as Debug>::fmt;
pub static ADDRESS_CELL: fn(&OnceCell<Address>, &mut Formatter<'_>) -> Result = <OnceCell<Address> as Debug>::fmt;

fn main() {
    std::hint::black_box(once_cell_b256());
    std::hint::black_box(&BLOOM);
    std::hint::black_box(&ADDRESS);
    std::hint::black_box(&ADDRESS_CELL);
}
