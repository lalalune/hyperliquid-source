//! Distribution of a collected fee, #115 `0x3c1ae50`.
use indexmap::IndexMap;
use node115_base::l1_map::L1Map;
use crate::wei::Wei;
use std::hash::{Hash, Hasher};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
impl Hash for Address {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}
pub type Token = u64;

/// Credits of one user in one token.
#[derive(Default)]
#[repr(C)]
pub struct Credits {
    pub extra: Wei,
    pub credited: Wei,
    reserved: u64,
    pub primary_paid: Wei,
    pub net: Wei,
    pub protocol: Wei,
}

/// Fee state of one user. The order of the fields is the one in which `0x4717c50` stores the default values; the compiler sorts them.
#[derive(Default)]
pub struct UserRow {
    referrer: Option<Address>,
    cached: Option<[u64; 15]>,
    volumes: L1Map<u64, u64>,
    since: Option<std::num::NonZeroU32>,
    pub credits: L1Map<Token, Credits>,
}
const _: () = assert!(size_of::<UserRow>() == 0xe0 && std::mem::offset_of!(UserRow, credits) == 0xa0 && std::mem::offset_of!(UserRow, referrer) == 0xc4);

impl UserRow {
    /// The address is an argument of the constructor's caller only.
    fn new(_user: Address) -> Self {
        Self::default()
    }
}

#[repr(C)]
pub struct FeeTracker {
    schedule: [u64; 22],
    pub users: IndexMap<Address, UserRow>,
    before_secondary: [u64; 8],
    pub secondary: L1Map<Address, L1Map<Token, Wei>>,
}
const _: () = assert!(std::mem::offset_of!(FeeTracker, users) == 0xb0 && std::mem::offset_of!(FeeTracker, secondary) == 0x138);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Split {
    /// Share in hundred-thousandths.
    pub share: u64,
    pub recipient: Address,
}
#[repr(C)]
pub struct Splits {
    pub rows: Vec<Split>,
    pub total: Wei,
    pub remainder: Address,
}
#[repr(C)]
pub struct Fee {
    pub primary: Option<(Wei, Address)>,
    pub splits: Option<Splits>,
    pub gross: Wei,
    pub rebate: Wei,
    pub protocol: Wei,
}
const _: () = assert!(std::mem::offset_of!(Fee, splits) == 0x28 && std::mem::offset_of!(Fee, gross) == 0x60);

/// A second user of the user map keeps its hash and find bodies out of line. This is a build condition, not a reconstructed function.
pub fn remove(users: &mut IndexMap<Address, UserRow>, user: &Address) -> bool {
    users.swap_remove(user).is_some()
}

impl FeeTracker {
    /// Forwards an address held by value. Written out in the loop below, the copy keeps storage markers and the loop is rotated.
    fn pay(&mut self, user: Address, token: Token, amount: Wei) {
        self.credit_split(&user, token, amount);
    }

    /// `0x3c1a3f0`
    #[inline(never)]
    pub fn credit_extra(&mut self, user: &Address, token: Token, amount: Wei) {
        self.users.entry(*user).or_default().credits.entry(token).or_default().extra += amount;
    }

    /// `0x3c1a250`
    #[inline(never)]
    pub fn credit_split(&mut self, user: &Address, token: Token, amount: Wei) {
        if amount == Wei(0) {
            return;
        }
        self.users.entry(*user).or_default().credits.entry(token).or_default().credited += amount;
        *self.secondary.entry(*user).or_default().entry(token).or_default() += amount;
    }

    /// Credits a collected fee: the protocol part and the net to `user`, the primary part to its recipient, and the
    /// secondary total in shares. A share above 1.01 or above what is left is skipped; the rest goes to `remainder`.
    #[inline(never)]
    pub fn distribute(&mut self, user: &Address, token: Token, fee: &Fee) {
        let credits = self.users.entry(*user).or_default().credits.entry(token).or_default();
        credits.protocol += fee.protocol;
        if let Some((amount, ref recipient)) = fee.primary {
            credits.net += fee.gross - fee.rebate - fee.protocol;
            credits.primary_paid += amount;
            self.users.entry(*recipient).or_insert_with(|| UserRow::new(*recipient)).credits.entry(token).or_default().credited += amount;
        }
        if let Some(Splits { rows, total, remainder }) = &fee.splits {
            if *total == Wei(0) {
                return;
            }
            let mut left = *total;
            for split in rows {
                let recipient = split.recipient;
                let Some(amount) = total.share(split.share as f64 / 100_000.0) else {
                    continue;
                };
                let Some(rest) = left.0.checked_sub(amount.0) else {
                    continue;
                };
                self.pay(recipient, token, amount);
                left = Wei(rest);
            }
            self.credit_split(remainder, token, left);
        }
    }
}
