//! Probe: the five chain_ext.rs address-set statics of node #115 (issue 3914).
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub type Address = [u8; 20];

#[inline(never)]
fn init_set2() -> BTreeSet<Address> {
    BTreeSet::from([[1; 20]])
}

#[no_mangle]
pub static SET2: LazyLock<BTreeSet<Address>> = LazyLock::new(init_set2);

#[inline(never)]
fn init_set1() -> BTreeSet<Address> {
    BTreeSet::from([[2; 20]])
}

#[no_mangle]
pub static SET1: LazyLock<BTreeSet<Address>> = LazyLock::new(init_set1);

#[inline(never)]
fn init_set3() -> BTreeSet<Address> {
    BTreeSet::from([[3; 20]])
}

#[no_mangle]
pub static SET3: LazyLock<BTreeSet<Address>> = LazyLock::new(init_set3);

#[inline(never)]
fn init_tag3_extended() -> BTreeSet<Address> {
    BTreeSet::from([[4; 20]])
}

#[no_mangle]
pub static TAG3_EXTENDED: LazyLock<BTreeSet<Address>> = LazyLock::new(init_tag3_extended);

#[inline(never)]
fn init_gated_tag3() -> BTreeSet<Address> {
    BTreeSet::from([[5; 20]])
}

#[no_mangle]
pub static GATED_TAG3: LazyLock<BTreeSet<Address>> = LazyLock::new(init_gated_tag3);
