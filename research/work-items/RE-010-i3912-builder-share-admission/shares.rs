#![allow(dead_code)]
#![forbid(unsafe_code)]
use std::collections::BTreeSet;
#[cfg(not(differential))]
use std::hint::black_box;
#[path = "../RE-008-i3928-exchange-user-known-115/harness/src/ex.rs"]
mod ex;
#[path = "../RE-008-i3928-exchange-user-known-115/harness/src/types.rs"]
mod types;

use types::{Address, Exchange};

mod alloc {
    #[global_allocator]
    static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

mod errors {
    include!("../RE-007-node115-oracle-decimal/harness/error/src/tags.rs");
}
use errors::Error;

#[repr(C)]
pub struct Row {
    pub share: u64,
    pub builder: Address,
}

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Row>() == 32 && offset_of!(Row, builder) == 8);
    assert!(size_of::<Error>() == 112 && align_of::<Error>() == 16);
    assert!(size_of::<Result<(), Error>>() == 112);
    assert!(offset_of!(Exchange<()>, spot_users) == 0x3f0);
    assert!(offset_of!(Exchange<()>, clearinghouses) == 0x7c0);
};

/// The primary participates in duplicate rejection only. Callers own the fee cap
/// and approvals. The sum bound applies after each successful checked addition.
#[inline(never)]
pub fn validate_shares(
    primary: &Address,
    rows: &[Row],
    exchange: &Exchange<()>,
) -> Result<(), Error> {
    if rows.is_empty() {
        return Ok(());
    }
    if rows.len() > 5 {
        return Err(Error::E317);
    }
    let mut used = BTreeSet::new();
    used.insert(*primary);
    let mut sum = 0u64;
    for Row { share, builder } in rows {
        if *share == 0 {
            return Err(Error::E318);
        }
        sum = sum.checked_add(*share).ok_or(Error::E318)?;
        if sum > 100_000 {
            return Err(Error::E318);
        }
        if !used.insert(*builder) {
            return Err(Error::E319);
        }
        if !exchange.user_known(builder) {
            return Err(Error::E320);
        }
    }
    Ok(())
}
#[path = "../RE-008-i3928-exchange-user-known-115/harness/src/comp.rs"]
mod comp;
use types::Clearinghouse;
type Wide = Exchange<[u8; 0xb70]>;
#[cfg(differential)]
include!("fixtures.rs");

// Keep the observed specializations available to the optimizer.
#[cfg(not(differential))]
fn main() {
    black_box(Exchange::<()>::user_known as fn(&Exchange<()>, &Address) -> bool);
    black_box(Wide::user_known as fn(&Wide, &Address) -> bool);
    black_box(comp::cu0 as fn(&Clearinghouse, &Address) -> u64);
    black_box(comp::cs0 as fn(&Exchange<()>, &Address) -> u64);
    black_box(comp::cu1 as fn(&Clearinghouse, &Address) -> u64);
    black_box(comp::cs1 as fn(&Exchange<()>, &Address) -> u64);
    black_box(comp::cu2 as fn(&Clearinghouse, &Address) -> u64);
    black_box(comp::cs2 as fn(&Exchange<()>, &Address) -> u64);
    black_box(comp::cu3 as fn(&Clearinghouse, &Address) -> u64);
    black_box(comp::cs3 as fn(&Exchange<()>, &Address) -> u64);
    black_box(comp::cu4 as fn(&Clearinghouse, &Address) -> u64);
    black_box(comp::cs4 as fn(&Exchange<()>, &Address) -> u64);
    black_box(comp::cu5 as fn(&Clearinghouse, &Address) -> u64);
    black_box(comp::cs5 as fn(&Exchange<()>, &Address) -> u64);
    black_box(comp::ru0 as fn(&mut Clearinghouse, &Address) -> u64);
    black_box(comp::rs0 as fn(&mut Exchange<()>, &Address) -> u64);
    black_box(comp::ru1 as fn(&mut Clearinghouse, &Address) -> u64);
    black_box(comp::rs1 as fn(&mut Exchange<()>, &Address) -> u64);
    black_box(comp::ru2 as fn(&mut Clearinghouse, &Address) -> u64);
    black_box(comp::rs2 as fn(&mut Exchange<()>, &Address) -> u64);

    black_box(std::collections::btree_set::IntoIter::<Address>::next as fn(_) -> _);
    black_box(std::collections::btree_set::IntoIter::<Address>::next_back as fn(_) -> _);
    let args = black_box(None::<(&Address, &[Row], &Exchange<()>)>);
    if let Some((a, b, c)) = args {
        let _ = black_box(validate_shares(a, b, c));
    }

    black_box(std::ptr::drop_in_place::<Error> as unsafe fn(*mut Error));
    black_box(std::ptr::drop_in_place::<errors::Inner> as unsafe fn(*mut errors::Inner));
    black_box(std::ptr::drop_in_place::<errors::T> as unsafe fn(*mut errors::T));
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
}
