//! Vote pair predicate at #115 VA 0x36872c0. The collector and stake
//! predicate receive the first set and history's active epoch.
use super::super::{Records, TREE};

#[derive(Debug, PartialEq, Eq)]
pub enum Selected {
    /// Two spans of 32-byte keys, in logical order (address, count).
    Ring([(u64, u64); 2]),
    Tree {
        root: u64,
        height: u64,
        count: u64,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    InvalidRing,
    /// Native divergence after a passing weight check.
    NonemptySecond,
}

/// Requires consistent trees and valid allocation tokens. The caller
/// owns the temporary collection and releases it before returning.
pub fn pair_quorum(
    records: &Records,
    active: u64,
    check: impl FnOnce(u64, Selected) -> bool,
) -> Result<bool, Failure> {
    let [[cap, ptr, head, len], [tag, root, _, count]] = *records;
    let selected = if cap == TREE {
        Selected::Tree {
            root: ptr,
            height: head,
            count: if ptr == 0 { 0 } else { len },
        }
    } else {
        let start = if len == 0 {
            0
        } else {
            head.checked_sub(cap).unwrap_or(head)
        };
        if len > cap || (len != 0 && start >= cap) {
            return Err(Failure::InvalidRing);
        }
        let first = len.min(cap - start);
        let addr = start
            .checked_mul(32)
            .and_then(|n| ptr.checked_add(n))
            .ok_or(Failure::InvalidRing)?;
        Selected::Ring([(addr, first), (ptr, len - first)])
    };
    if !check(active, selected) {
        return Ok(false);
    }
    if count != 0 && (tag != TREE || root != 0) {
        return Err(Failure::NonemptySecond);
    }
    Ok(true)
}
pub mod weighted;
