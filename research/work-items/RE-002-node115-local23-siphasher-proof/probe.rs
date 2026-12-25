use siphasher::sip128::Hasher128;
use std::hash::{BuildHasher, Hasher, RandomState};

#[no_mangle]
pub fn vendor64(a: u64, b: u64, key: &[u8; 20]) -> u64 {
    let mut h = siphasher::sip::SipHasher13::new_with_keys(a, b);
    feed(&mut h, key);
    h.finish()
}

#[no_mangle]
pub fn vendor128(a: u64, b: u64, key: &[u8; 20]) -> siphasher::sip128::Hash128 {
    let mut h = siphasher::sip128::SipHasher13::new_with_keys(a, b);
    feed(&mut h, key);
    h.finish128()
}

#[no_mangle]
pub fn standard(s: RandomState, key: &[u8; 20]) -> u64 {
    let mut h = s.build_hasher();
    feed(&mut h, key);
    h.finish()
}

#[inline(never)]
fn feed<H: Hasher>(h: &mut H, data: &[u8]) {
    h.write(data)
}

#[no_mangle]
pub fn short64(a: u64, b: u64, key: &[u8; 16]) -> u64 {
    let mut h = siphasher::sip::SipHasher13::new_with_keys(a, b);
    feed(&mut h, key);
    h.finish()
}

#[no_mangle]
pub fn short128(a: u64, b: u64, key: &[u8; 16]) -> siphasher::sip128::Hash128 {
    let mut h = siphasher::sip128::SipHasher13::new_with_keys(a, b);
    feed(&mut h, key);
    h.finish128()
}

#[no_mangle]
pub fn short_std(s: RandomState, key: &[u8; 16]) -> u64 {
    let mut h = s.build_hasher();
    feed(&mut h, key);
    h.finish()
}
