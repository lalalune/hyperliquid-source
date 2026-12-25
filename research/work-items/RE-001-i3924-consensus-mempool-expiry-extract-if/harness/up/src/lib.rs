//! Upstream stand-in (MIT): pushing an expiry row here instantiates RawVec<(NaiveDateTime, [u8; 32])>::grow_one
//! in another crate. The harness then calls that instance through the GOT, as #115 does (slot 0x64e5128);
//! without this crate the call is a direct PLT32 call (offline.log).
use chrono::NaiveDateTime;
pub fn add(v: &mut Vec<(NaiveDateTime, [u8; 32])>, row: (NaiveDateTime, [u8; 32])) {
    v.push(row)
}
