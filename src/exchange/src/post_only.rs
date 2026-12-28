//! The post-only period of node #115 (`RE-010-i3919-post-only-period`).
use std::time::Duration;

use crate::clock::ExchangeTime;

/// The end of the post-only period that `0x54ae08f..0x54ae383` sets, or `None`
/// where it leaves the two words as they are. It has no other condition, so
/// each run of the begin step during a pause moves the end. `chain` is the byte
/// at `+0x170a`, and `last_hlp_cancel` the time at `+0x4df8`.
pub fn post_only_until(
    chain: u8,
    now: ExchangeTime,
    height: u64,
    last_hlp_cancel: ExchangeTime,
) -> Option<(ExchangeTime, u64)> {
    let is_paused = chain >= 2 && now > last_hlp_cancel.deadline(Duration::from_secs(30));
    is_paused.then(|| (now.deadline(Duration::from_secs(120)), height.saturating_add(200)))
}
