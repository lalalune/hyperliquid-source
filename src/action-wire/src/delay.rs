//! Action delay and add-liquidity-only predicates at 0x36c2fa0,
//! 0x36c3000 and 0x36c5680. Only the inspected fields are interpreted.
//! These are native records, separate from their MessagePack representation.

use crate::variants::tag_to_index;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct OrderWire(pub [u8; 56]);

impl OrderWire {
    pub fn is_alo(&self) -> bool {
        self.0[9] == 2 && self.0[0] == 0
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ModifyWire {
    pub prefix: [u8; 24],
    pub order: OrderWire,
}

/// 0x38ffea0 advances through the first rejected order, inclusive.
/// The first read uses kind 3 as the empty iterator sentinel.
#[inline(never)]
pub fn orders_alo_only(it: &mut std::slice::Iter<'_, OrderWire>) -> bool {
    let first = match it.next().copied() {
        Some(w) if w.0[9] != 3 => w,
        _ => return false,
    };
    first.is_alo() && it.all(OrderWire::is_alo)
}

/// Boolean projection of 0x41d5d10. The oversized path drops an internal
/// error with tag 0x158 before returning false.
pub fn batch_modify_alo_only(rows: &[ModifyWire]) -> bool {
    !rows.is_empty() && rows.len() <= 10_000 && rows.iter().all(|row| row.order.is_alo())
}

/// Payloads read by the delay predicates. Pass the already classified inner
/// action for MultiSig. Only priority and ALO status propagate to its wrapper.
#[derive(Clone, Copy)]
pub enum Payload<'a> {
    None,
    BatchModify(&'a [ModifyWire]),
    Modify(&'a ModifyWire),
    Order(&'a [OrderWire]),
    MultiSig(Classification),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Classification {
    pub priority: u8,
    pub is_not_exempt: bool,
    pub is_alo_only: bool,
    /// 0x36c5b00 recognizes both cancellation variants through MultiSig.
    pub is_cancel: bool,
}

/// Reject unknown tags and incompatible payloads before reading any record.
pub fn classify(tag: u64, payload: Payload<'_>) -> Option<Classification> {
    let index = tag_to_index(tag)?;
    let is_alo_only = match (index, payload) {
        (2, Payload::BatchModify(rows)) => batch_modify_alo_only(rows),
        (12, Payload::Modify(row)) => row.order.is_alo(),
        (14, Payload::Order(rows)) => orders_alo_only(&mut rows.iter()),
        (52, Payload::MultiSig(inner)) => {
            return Some(Classification {
                is_not_exempt: true,
                ..inner
            });
        }
        (2 | 12 | 14 | 52, _) => return None,
        (_, Payload::None) => false,
        _ => return None,
    };
    let priority = match index {
        0 | 2 | 3 | 4 | 10 | 12 | 14 | 18 | 28 | 35..=39 | 72 | 74 | 78 | 79 | 89 => 0,
        7 | 13 | 42..=44 => 1,
        _ => 2,
    };
    let is_not_exempt = !crate::user::is_user_signed(index);
    Some(Classification {
        priority,
        is_not_exempt,
        is_alo_only,
        is_cancel: matches!(index, 3 | 4),
    })
}

mod seconds;
pub use seconds::{DelayConfig, DelayError, Timing};
