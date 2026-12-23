#![forbid(unsafe_code)]
extern crate keys;
mod fixed_range;
mod lookup;
mod range;

use fixed_range::is_fixed_system_address;
use keys::{address, Known};
use range::within;
use range::Family::{self, *};

impl Family {
    #[inline(always)]
    fn fixed(self, user: &[u8; 20]) -> bool {
        let bounds = self.limits();
        let mut r = [0; 20]..self.key(bounds.end);
        r.start[0] = self.prefix();
        r.start[12..].copy_from_slice(&bounds.start.to_be_bytes());
        r.contains(user)
    }
}

#[inline(never)]
pub fn is_special_address(user: &[u8; 20]) -> bool {
    (0..30).any(|i| address(Known::at(i)).0 == *user)
        || P20.fixed(user)
        || P30.fixed(user)
        || P31.fixed(user)
        || P32.fixed(user)
        || P40.fixed(user)
        || within(P50, user)
}

fn main() {
    std::hint::black_box(is_fixed_system_address as *const ());
    std::hint::black_box(within as *const ());
    std::hint::black_box(is_special_address as *const ());
}
