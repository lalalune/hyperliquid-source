#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;
use s2_deps::User;

#[repr(C)]
pub struct BolePoolHeader {
    pub _pad: [u8; 0x58],
}

pub struct BoleUserState {
    pub _pad: [u8; 64],
}

#[inline(never)]
pub fn get_user_state<'a>(hdr: &'a mut BolePoolHeader, user: &User) -> &'a mut BoleUserState {
    if black_box(false) {
        panic!()
    }
    black_box((hdr, user));
    panic!()
}

#[inline(never)]
pub fn clear_user_state(us: &mut BoleUserState) {
    if black_box(false) {
        panic!()
    }
    black_box(us);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn bole_header_layout() {
        assert_eq!(size_of::<BolePoolHeader>(), 0x58);
        assert_eq!(size_of::<BoleUserState>(), 64);
    }
}
