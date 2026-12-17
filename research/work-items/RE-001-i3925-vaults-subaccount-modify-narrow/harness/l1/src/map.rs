//! ABI boundary for the per-master map lookup (`0x4716880`). Only the call
//! signature is modelled: the body is a stub and is not compared.
use crate::{sub_account::SubAccount, User};
use std::hint::black_box;

pub struct SubAccountsByMaster {
    raw: [u64; 9],
}

impl SubAccountsByMaster {
    #[inline(never)]
    pub(crate) fn get(&self, master: &User) -> Option<&Vec<SubAccount>> {
        if black_box(false) {
            panic!();
        }
        black_box((self, master));
        black_box(None)
    }

    #[inline(never)]
    pub(crate) fn get_mut(&mut self, master: &User) -> Option<&mut Vec<SubAccount>> {
        if black_box(false) {
            panic!();
        }
        black_box((&*self, master));
        black_box(None)
    }
}
