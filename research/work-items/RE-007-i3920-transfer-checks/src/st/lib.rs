#![forbid(unsafe_code)]
//! The parts of the state that the two functions read. Other fields are padding.
use l1::dex_registry::Registry;
use l1::l1_map::L1Map;
use l1::spot::Spot;
use l1::Address;

#[repr(C)]
pub struct Account {
    pub rows: Vec<u64>,
    pub rest: [u64; 19],
    pub bytes: [u8; 7],
    pub flag: bool,
}

#[repr(C)]
pub struct State {
    pub head: [u64; 16],
    pub spot: Spot,
    pub mid: [u64; 0x266 - 16 - 119],
    pub perps: Registry,
    pub mid2: [u64; 0x2b0 - 0x268],
    pub accounts: L1Map<Address, Account>,
}

impl State {
    /// The byte at +0xb7 of the row that `user` has in the map at +0x1588.
    pub fn account_flag(&self, user: &Address) -> Option<bool> {
        self.accounts.get(&{ *user }).map(|account| account.flag)
    }
}
