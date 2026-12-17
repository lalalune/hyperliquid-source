use alt_evm_decode::{state::Time, TransactionSigned};
use alt_evm_primitives::Address;
use std::hint::black_box;
use small_map::SmallMap;

type Pending = Vec<(Time, TransactionSigned)>;
type Pool = SmallMap<Address, Pending>;
const _: () = assert!(size_of::<(Time, TransactionSigned)>() == 352);
const _: () = assert!(size_of::<(Address, Pending)>() == 48);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Vec<TransactionSigned>>(data)));
    drop(black_box(rmp_serde::from_slice::<Pool>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Pool>(text)));
    }
}
