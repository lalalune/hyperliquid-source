//! Borrowed x86-64 result layouts at the funding helper/serial mapper boundary.
//!
//! The source Vec remains the owner. These views must never be handed to a
//! native destructor or treated as ownership transfers. Absent-largest payloads
//! and padding have no target value contract. No native memory is read here.
use node115_funding_settlement_user::{Address, Largest};
use core::num::NonZeroU32;

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timestamp {
    pub date_word: NonZeroU32,
    pub seconds: u32,
    pub nanos: u32,
}

#[repr(C)]
#[derive(Clone, Debug)]
pub struct Record {
    pub asset: u64,
    pub payment: i64,
    pub size: i64,
    pub rate: f64,
    pub notional: i64,
    pub user: Address,
    pub time: Timestamp,
}

pub struct Settlement {
    pub records: Vec<Record>,
    pub total_payment: i64,
    pub largest: Option<Largest>,
}

impl From<node115_funding_settlement_user::Settlement> for Settlement {
    /// Convert the existing logical model into owned records with the observed
    /// layout. This adapter may allocate; native allocation history is excluded.
    fn from(value: node115_funding_settlement_user::Settlement) -> Self {
        Self {
            records: value.records.into_iter().map(|r| Record {
                asset: r.asset, payment: r.payment, size: r.size, rate: r.rate,
                notional: r.notional, user: r.user,
                time: Timestamp {date_word:r.time.date_word, seconds:r.time.seconds, nanos:r.time.nanos},
            }).collect(),
            total_payment: value.total_payment,
            largest: value.largest,
        }
    }
}
use core::marker::PhantomData;

/// 80-byte result written at 0x4205c5b, with the record header first.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SettlementView<'a> {
    pub capacity: usize,
    pub records: *const Record,
    pub length: usize,
    pub total_payment: i64,
    /// 0 = no largest record; 1 = present. The caller also recognizes 2,
    /// but that value is not produced by the selected helper's return paths.
    pub largest_tag: u64,
    pub largest_asset: u64,
    pub largest_absolute_notional: u64,
    pub largest_user: Address,
    lifetime: PhantomData<&'a Settlement>,
}

/// 104-byte collector row at 0x3914245. The outer account address is
/// independent of the largest record's embedded address.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AccountSettlementView<'a> {
    pub user: Address,
    pub settlement: SettlementView<'a>,
}

impl Settlement {
    /// Project initialized fields without allocating or relinquishing the Vec.
    /// For an absent largest record, payload zeros are our deterministic choice;
    /// the target leaves those fields unspecified and only the tag is active.
    pub fn native_view(&self) -> SettlementView<'_> {
        let (largest_tag, largest_asset, largest_absolute_notional, largest_user) =
            match &self.largest {
                None => (0, 0, 0, [0; 20]),
                Some(largest) => (1, largest.asset, largest.absolute_notional, largest.user),
            };
        SettlementView {
            capacity: self.records.capacity(),
            records: self.records.as_ptr(),
            length: self.records.len(),
            total_payment: self.total_payment,
            largest_tag,
            largest_asset,
            largest_absolute_notional,
            largest_user,
            lifetime: PhantomData,
        }
    }

    /// Borrow the selected serial collector's row shape, including an empty
    /// settlement. An empty record vector is not the caller's tag-2 skip case.
    pub fn native_account_view(&self, user: Address) -> AccountSettlementView<'_> {
        AccountSettlementView {
            user,
            settlement: self.native_view(),
        }
    }
}
