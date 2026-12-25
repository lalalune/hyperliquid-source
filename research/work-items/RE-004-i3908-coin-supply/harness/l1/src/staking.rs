use crate::spot::Address;
#[cfg(not(test))]
use std::hint::black_box;

#[repr(C)]
pub struct Staking {
    pub head: [u64; 17],
    pub fund_on: bool,
    pub fund: u64,
}

pub struct Summary {
    pub delegated: u64,
    pub undelegated: u64,
    pub pending: u64,
    pub count: u64,
}

impl Staking {
    /// Stand-in for 0x3c3ae00, whose body is not part of this packet. Its result is opaque to the caller.
    #[cfg(not(test))]
    #[inline(never)]
    pub fn summary(&self, mut user: Address) -> Summary {
        black_box((self as *const _, &mut user));
        black_box(Summary { delegated: 0, undelegated: 0, pending: 0, count: 0 })
    }

    /// Stand-in for the unit tests: the first words of the state, for every user but the zero address.
    #[cfg(test)]
    pub fn summary(&self, user: Address) -> Summary {
        let part = |i: usize| if user.0 == [0; 20] { 0 } else { self.head[i] };
        Summary { delegated: part(0), undelegated: part(1), pending: part(2), count: 0 }
    }
}
