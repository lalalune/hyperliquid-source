//! Layout witness for rejected mempool rows. Unobserved variant payloads are unknown.
type Key = [u8; 32];
pub enum Reason {
    Other([u64; 8]),
    K1,
    K2,
    K3,
    K4,
    K5,
    K6,
    K7,
    K8,
    K9,
    K10,
    K11,
    K12,
    K13,
    K14,
    K15,
    K16(String, #[cfg(not(single))] String),
    K17,
    K18,
    #[cfg(not(shift))]
    K19(String),
    #[cfg(shift)]
    K19,
    #[cfg(not(shift))]
    K20,
    #[cfg(shift)]
    K20(String),
    K21,
    K22,
    K23,
    K24,
    K25,
    K26,
    K27,
    K28,
    K29,
    K30,
    K31,
    K32(String),
    K33,
    K34,
    K35,
    K36,
    NotSigned(Key),
    K38,
    Conflict(Key, Key),
    K40,
    K41,
    K42,
    Large(Key, usize),
    K44,
    K45,
}
include!("../RE-008-node115-rpc-constructor/alloc.rs");
type Rejected = (Key, Reason);
const _: () = {
    assert!(size_of::<Reason>() == 72 && size_of::<Rejected>() == 104);
    assert!(std::mem::offset_of!(Rejected, 1) == 32);
};
#[no_mangle]
pub fn retain() {
    use std::{hint::black_box, ptr::drop_in_place};
    black_box(drop_in_place::<Rejected> as *const ());
    black_box(drop_in_place::<Vec<Rejected>> as *const ());
}
