//! Upstream stand-in (MIT): pushing a 32-byte key here instantiates RawVec<[u8; 32]>::grow_one in
//! another crate. The harness then calls that instance through the GOT, as #115 does (slot 0x64e5108 ->
//! 0x5962b60); without this crate the call is a direct PLT32 call and the body is one byte shorter (offline.log).
pub fn add(v: &mut Vec<[u8; 32]>, k: [u8; 32]) {
    v.push(k)
}
