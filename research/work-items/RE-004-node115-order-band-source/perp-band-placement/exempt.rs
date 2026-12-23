#![no_std]
extern crate node115_spot_price_band as gate;
#[unsafe(no_mangle)]
pub fn exempt(key: &[u8; 20]) -> bool {
    gate::EXEMPT_KEYS.iter().any(|entry| entry == key)
}
