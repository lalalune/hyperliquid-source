//! Compact #115 group and item transitions. The helper return tags and
//! downstream action implementations are supplied at the observed boundaries.

use std::collections::BTreeSet;

use crate::state::ACTION_SUCCESS_CODE;

mod prepare;
pub use prepare::{CheckedAction, IndexedStatus, prepare_action_group, prepare_action_groups};

pub type Address = [u8; 20];

/// The descriptor key comes from a different argument than the inline key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedAction<T> {
    pub tag: u16,
    pub inline: Address,
    pub descriptor: Address,
    pub payload: T,
}

/// Logical keys for the selected singleton/hash and ordered lookups.
#[derive(Default, Debug)]
pub struct ActionMembership {
    pub inline_keys: BTreeSet<Address>,
    pub descriptor_keys: BTreeSet<Address>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum ItemResult<R> {
    /// The zero group flag emits 0xc6, failed membership emits 0x36.
    Rejected(u16),
    /// Preserve the input tag when the handler copies an existing variant.
    InputVariant(u16),
    InnerRejected(u16),
    /// Result of the continuation following the successful counter store.
    Continued(R),
}

#[derive(Debug, Eq, PartialEq)]
pub struct GroupResult<R> {
    /// None means the group predicate bypassed the precheck.
    pub precheck: Option<u16>,
    pub items: Vec<ItemResult<R>>,
    /// Optional inline key at reply +0x28, in the same order as items.
    pub reply_keys: Vec<Option<Address>>,
}

/// Compact qwords at +0, +8, +0xb40 and +0xb48. The two cumulative
/// counters cover both the group precheck and the admitted item checks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ActionState {
    pub index_tag: u64,
    pub index: u64,
    pub checks: u64,
    pub successful_checks: u64,
}

impl ActionState {
    pub(crate) fn begin(&mut self) {
        // After the transient cleared tag, 0x5483e0e initializes the pair.
        self.index_tag = 1;
        self.index = 0;
    }

    fn checked_tag(&mut self, check: impl FnOnce(&Self) -> u16) -> u16 {
        self.checks = self.checks.saturating_add(1);
        let tag = check(self);
        if tag == ACTION_SUCCESS_CODE {
            self.successful_checks = self.successful_checks.saturating_add(1);
        }
        tag
    }

    fn finish_item(&mut self) {
        // 0x58676d6 and 0x5867875 test only the low dword. An existing
        // tag's high bits survive even if the value saturates.
        if self.index_tag as u32 == 1 {
            self.index = self.index.saturating_add(1);
        } else {
            self.index_tag = 1;
            self.index = 1;
        }
    }

    /// The group predicate is the result of the external helper at 0x58679a0.
    /// The paired helper slots 0x64e7ee8/0x64e7ef0 run once for the group
    /// (None) and again for each admitted item (Some). Only the successful
    /// item path reaches the caller's continuation, which includes any
    /// further expiry checks, action routing and callbacks.
    pub fn execute_group<T, R>(
        &mut self,
        predicate: bool,
        items: &[PreparedAction<T>],
        membership: &ActionMembership,
        mut fallback: impl FnMut(&Address) -> u8,
        mut check: impl FnMut(&Self, Option<&T>) -> u16,
        mut continuation: impl FnMut(&Self, &T) -> R,
    ) -> GroupResult<R> {
        let precheck = predicate.then(|| self.checked_tag(|s| check(s, None)));
        let admitted = precheck == Some(ACTION_SUCCESS_CODE);
        let mut results = Vec::with_capacity(items.len());
        let mut reply_keys = Vec::with_capacity(items.len());
        for item in items {
            // 0x586760c selects the key before the handler, and 0x58676bd
            // clears its presence on group refusal. Handler errors keep it.
            reply_keys.push((admitted && item.tag == ACTION_SUCCESS_CODE).then_some(item.inline));
            let outcome = if !admitted {
                ItemResult::Rejected(0xc6)
            } else if item.tag != ACTION_SUCCESS_CODE {
                ItemResult::InputVariant(item.tag)
            } else if !membership.inline_keys.contains(&item.inline)
                && !membership.descriptor_keys.contains(&item.descriptor)
                && fallback(&item.inline) != 1
            {
                ItemResult::Rejected(0x36)
            } else {
                let tag = self.checked_tag(|s| check(s, Some(&item.payload)));
                if tag == ACTION_SUCCESS_CODE {
                    ItemResult::Continued(continuation(self, &item.payload))
                } else {
                    ItemResult::InnerRejected(tag)
                }
            };
            self.finish_item();
            results.push(outcome);
        }
        GroupResult {
            precheck,
            items: results,
            reply_keys,
        }
    }
}
