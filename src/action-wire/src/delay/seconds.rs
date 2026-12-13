//! Seconds before the caller's optional floor, fallback and scale.
//! See RE-010-node115-action-delay-seconds for the 92-way table and probes.
use super::{ModifyWire, OrderWire};
use crate::variants::tag_to_index;

/// The inspected fields of the native configuration. Use finite,
/// nonnegative configuration values. These are separate from the order's
/// integer priority bid, which uses units of 1/100,000,000.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DelayConfig {
    /// Native word at +0. A nonzero value caps the bid before division.
    pub cap_priority: bool,
    /// +0x20
    pub minimum_delay: f64,
    /// +0x28
    pub default_delay: f64,
    /// +0x30
    pub maximum_priority: f64,
}

/// Native flags at action +0x20 (cancel, batch) or +0x58 (modify).
/// For order, grouping is the byte at +0x58 and priority is at +0x5c.
/// The names below describe the observed delay behavior.
#[derive(Clone, Copy)]
pub enum Timing<'a> {
    Plain,
    Cancel {
        immediate: bool,
    },
    Modify {
        row: &'a ModifyWire,
        use_default: bool,
    },
    BatchModify {
        rows: &'a [ModifyWire],
        use_default: bool,
    },
    Order {
        rows: &'a [OrderWire],
        grouping: u8,
        priority: u32,
    },
    MultiSig(Result<f64, DelayError>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum DelayError {
    InvalidPriority = 0xb6,
    InvalidOrderType = 0xb7,
    InvalidAsset = 0xb9,
    MixedOrderTypes = 0xba,
    TooManyModifications = 0x158,
}

impl DelayConfig {
    /// Delay result at 0x36c3030. An unknown tag or mismatched record kind
    /// has no native counterpart and returns None.
    pub fn seconds(&self, tag: u64, input: Timing<'_>) -> Option<Result<f64, DelayError>> {
        let index = tag_to_index(tag)?;
        let default = self.default_delay;
        Some(match (index, input) {
            (0, Timing::Plain) => Ok(0.0),
            (44, Timing::Plain) => Ok(4.0),
            (3 | 4, Timing::Cancel { immediate }) => Ok(if immediate { 0.0 } else { default }),
            (2, Timing::BatchModify { rows, use_default }) => {
                if rows.len() > 10_000 {
                    Err(DelayError::TooManyModifications)
                } else if use_default || rows.iter().any(|r| !r.order.is_alo()) {
                    Ok(default)
                } else {
                    Ok(0.0)
                }
            }
            (12, Timing::Modify { row, use_default }) => {
                // The single-row path skips insertion for the absent kind.
                let empty = row.order.0[9] == 3;
                Ok(if use_default || (!empty && !row.order.is_alo()) {
                    default
                } else {
                    0.0
                })
            }
            (
                14,
                Timing::Order {
                    rows,
                    grouping,
                    priority,
                },
            ) => self.order_seconds(rows, if grouping == 3 { priority } else { 0 }),
            (52, Timing::MultiSig(inner)) => inner,
            (2..=4 | 12 | 14 | 52, _) => return None,
            (_, Timing::Plain) => Ok(default),
            _ => return None,
        })
    }

    /// 0x3bf0630. The zero-bid path uses an all-rows test, including an
    /// empty slice. The positive-bid scan stops on the kind-3 sentinel.
    pub fn order_seconds(&self, rows: &[OrderWire], priority: u32) -> Result<f64, DelayError> {
        if priority == 0 {
            return Ok(if rows.iter().all(OrderWire::is_alo) {
                0.0
            } else {
                self.default_delay
            });
        }
        let (mut alo, mut ioc) = (false, false);
        for row in rows {
            match (row.0[9], row.0[0]) {
                (3, _) => break,
                (2, 0) => alo = true,
                (2, 1) => ioc = true,
                _ => return Err(DelayError::InvalidOrderType),
            }
            let asset = u32::from_le_bytes(row.0[32..36].try_into().unwrap());
            if asset >= 100_000_000 && (asset - 100_000_000) % 10 < 2 {
                return Err(DelayError::InvalidAsset);
            }
        }
        if alo && ioc {
            return Err(DelayError::MixedOrderTypes);
        }
        if alo {
            return Ok(0.0);
        }
        let mut bid = f64::from(priority) / 100_000_000.0;
        if self.cap_priority {
            bid = self.maximum_priority.min(bid);
        }
        let fraction = 1.0 - bid / self.maximum_priority;
        if !(0.0..=1.0).contains(&fraction) {
            return Err(DelayError::InvalidPriority);
        }
        let span = (self.default_delay - self.minimum_delay).max(0.0);
        let seconds = self.minimum_delay + fraction * span;
        Ok(if seconds == f64::INFINITY {
            18_446_744_073_709_551_616.0
        } else {
            seconds
        })
    }
}

impl DelayConfig {
    /// Caller window 0x3becea1..0x3becf7a. On error the caller releases the
    /// payload and substitutes 0.4 seconds, bypassing the optional floor.
    /// This is the product before the caller's later range conversions.
    pub fn scaled_seconds(&self, result: Result<f64, DelayError>, floor: bool, scale: f64) -> f64 {
        let seconds = match result {
            Err(_) => 0.4,
            Ok(s) if floor && s <= self.default_delay => self.default_delay,
            Ok(s) => s,
        };
        seconds * scale
    }
}
