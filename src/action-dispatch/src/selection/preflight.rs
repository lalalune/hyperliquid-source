//! Decode the 0x36c3030 inputs before the wrapped caller decides whether to route.
use super::{load, DispatchError};
use crate::callers::Preflight;
use action_wire::delay::{DelayConfig, DelayError, ModifyWire, OrderWire, Timing};

fn modify(bytes: &[u8]) -> ModifyWire {
    ModifyWire {
        prefix: bytes[..24].try_into().unwrap(),
        order: OrderWire(bytes[24..80].try_into().unwrap()),
    }
}

impl Preflight<'_> {
    pub(crate) fn config(settings: &[u8; 64]) -> DelayConfig {
        let word = |at| u64::from_le_bytes(settings[at..at + 8].try_into().unwrap());
        DelayConfig {
            cap_priority: word(0) != 0,
            minimum_delay: f64::from_bits(word(32)),
            default_delay: f64::from_bits(word(40)),
            maximum_priority: f64::from_bits(word(48)),
        }
    }

    /// The inner error is a timing result consumed by the caller. A malformed
    /// detached record instead fails the outer Result and cannot select fallback.
    pub fn delay(&self) -> Result<Result<f64, DelayError>, DispatchError> {
        let (index, leaf) = self.request.action.leaf()?;
        let read = |at, size| load(leaf.bytes, at, size);
        let tag = read(0, 8)?;
        let batch;
        let single;
        let orders;
        let input = match index {
            2 => {
                if read(24, 8)? > 10_000 {
                    return Ok(Err(DelayError::TooManyModifications));
                }
                batch = leaf.records(80)?.map(modify).collect::<Vec<_>>();
                Timing::BatchModify {
                    rows: &batch,
                    use_default: read(32, 1)? != 0,
                }
            }
            3 | 4 => Timing::Cancel {
                immediate: read(32, 1)? != 0,
            },
            12 => {
                let use_default = read(88, 1)? != 0;
                single = modify(&leaf.bytes[8..88]);
                Timing::Modify {
                    row: &single,
                    use_default,
                }
            }
            14 => {
                let grouping = read(88, 1)? as u8;
                let priority = if grouping == 3 {
                    read(92, 4)? as u32
                } else {
                    0
                };
                orders = leaf
                    .records(56)?
                    .map(|row| OrderWire(row.try_into().unwrap()))
                    .collect::<Vec<_>>();
                Timing::Order {
                    rows: &orders,
                    grouping,
                    priority,
                }
            }
            _ => Timing::Plain,
        };
        Self::config(&self.settings)
            .seconds(tag, input)
            .ok_or(DispatchError::InvalidTag(tag))
    }

    /// Product at 0x3becf7a. Supply the multiplier from preflight state +0x70
    /// after the update at 0x3bece4c. Assumes finite nonnegative configuration.
    pub fn scaled_delay(&self, scale: f64) -> Result<f64, DispatchError> {
        Ok(Self::config(&self.settings).scaled_seconds(
            self.delay()?,
            self.settings[56] == 1,
            scale,
        ))
    }
}
