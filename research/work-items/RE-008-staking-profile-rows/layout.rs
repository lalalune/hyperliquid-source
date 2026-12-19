// Compile against the exact library used to instantiate the two visitors.
use alt_state_decode::{CValidator, CValidatorProfile as Profile, L1Map};
use std::mem::{offset_of, size_of};

type Row = (CValidator, Profile);
type ResultMap = Option<L1Map<CValidator, Profile>>;

#[no_mangle]
pub static ROW_LAYOUT: [usize; 8] = [
    size_of::<Row>(),
    offset_of!(Row, 0),
    size_of::<CValidator>(),
    offset_of!(Row, 1),
    size_of::<Profile>(),
    offset_of!(Profile, name),
    offset_of!(Profile, description),
    size_of::<ResultMap>(),
];

#[no_mangle]
pub static DUPLICATE: ResultMap = None;
