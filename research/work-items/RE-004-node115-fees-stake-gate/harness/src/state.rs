//! State layout and traded volume. The filler fields only fix the offsets.
use indexmap::IndexMap;
use outside::overflow;
use std::{
    iter::Sum,
    panic::Location,
    sync::LazyLock,
};

pub type Address = [u8; 20];

macro_rules! quantity {
    ($name:ident) => {
        #[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(pub u64);
        impl std::ops::Add for $name {
            type Output = Self;
            #[inline]
            fn add(self, other: Self) -> Self {
                match self.0.checked_add(other.0) {
                    Some(sum) => Self(sum),
                    None => {
                        overflow(0, Location::caller());
                        Self(self.0.saturating_add(other.0))
                    }
                }
            }
        }
        impl Sum for $name {
            fn sum<I: Iterator<Item = Self>>(values: I) -> Self {
                values.fold(Self(0), |sum, value| sum + value)
            }
        }
    };
}
quantity!(Ntl);
quantity!(Wei);

#[repr(C)]
#[derive(Default)]
pub struct PerpVolume {
    flag: bool,
    before: [u64; 9],
    pub scaled: Ntl,
    pub raw: Ntl,
    after: [u64; 3],
}
#[repr(C)]
#[derive(Default)]
pub struct SpotVolume {
    before: [u64; 8],
    pub scaled: Ntl,
    pub raw: Ntl,
}
pub static EMPTY_PERP: LazyLock<PerpVolume> = LazyLock::new(PerpVolume::default);
pub static EMPTY_SPOT: LazyLock<SpotVolume> = LazyLock::new(SpotVolume::default);

#[repr(C)]
pub struct PerpVenue {
    before: [u64; 12],
    pub users: IndexMap<Address, PerpVolume>,
    after: [u64; 141],
}

#[repr(C)]
pub struct SubAccount {
    name: String,
    pub address: Address,
    after: [u8; 20],
}
const _: () = assert!(size_of::<SubAccount>() == 0x40 && std::mem::offset_of!(SubAccount, address) == 0x18);

/// `GAP` words are inserted before the perp list in one of the layouts.
#[repr(C)]
pub struct State<const GAP: usize> {
    before: [u64; 126],
    pub spot: IndexMap<Address, SpotVolume>,
    middle: [u64; 113],
    gap: [u64; GAP],
    pub perps: Vec<PerpVenue>,
    after: [u64; 182],
    pub staking: [u64; 50],
    more: [u64; 1448],
    pub sub_accounts: IndexMap<Address, Vec<SubAccount>>,
    last: [u64; 128],
    pub owners: owners::Owners,
}
pub type Compact = State<0>;
pub type Extended = State<0x16e>;
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Compact, spot) == 0x3f0 && offset_of!(Compact, perps) == 0x7c0 && offset_of!(Compact, staking) == 0xd88);
    assert!(offset_of!(Compact, sub_accounts) == 0x3c58 && offset_of!(Compact, owners) == 0x40a0 && offset_of!(Extended, owners) == 0x4c10);
};

impl<const GAP: usize> State<GAP> {
    /// Scaled and raw traded volume of a user over all perp venues and the spot map (`0x2a8ae60`).
    #[cfg_attr(vn, inline(never))]
    #[cfg_attr(vi, inline)]
    pub fn volumes(&self, user: Address) -> (Ntl, Ntl) {
        let mut total = (Ntl(0), Ntl(0));
        for venue in &self.perps {
            let row = venue.users.get(&user).unwrap_or(&EMPTY_PERP);
            total = (total.0 + row.scaled, total.1 + row.raw);
        }
        let spot = self.spot.get(&user).unwrap_or(&EMPTY_SPOT);
        (total.0 + spot.scaled, total.1 + spot.raw)
    }

    /// Scaled volume of a user together with its sub-accounts.
    #[cfg_attr(si, inline)]
    #[cfg_attr(sa, inline(always))]
    pub fn volume_with_sub_accounts(&self, user: Address) -> Ntl {
        self.volume_from(Ntl(0), user)
    }
    /// The same with a start value; a second caller with another start keeps the argument of the fold.
    #[cfg_attr(sa, inline(always))]
    pub fn volume_from(&self, start: Ntl, user: Address) -> Ntl {
        let users = std::iter::once(user).chain(self.sub_accounts.get(&{ user }).into_iter().flatten().map(|sub| sub.address));
        #[cfg(not(each))]
        let sum = users.fold(start, |sum, user| sum + self.volumes(user).0);
        // The same sum in the spelling that gives the inlined loop of `0x2c59480`.
        #[cfg(each)]
        let sum = {
            let mut sum = start;
            users.for_each(|user| sum = sum + self.volumes(user).0);
            sum
        };
        sum
    }

    /// The user is a sub-account with a known owner.
    pub fn has_owner(&self, user: Address) -> bool {
        self.owners.has(user)
    }
}
