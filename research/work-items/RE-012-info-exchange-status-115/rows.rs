// SPDX-License-Identifier: MIT
//! Node #115 exchangeStatus projection. Unknown state fields are opaque.
#[cfg(not(zoned))]
type Date = chrono::NaiveDateTime;
#[cfg(zoned)]
type Date = chrono::DateTime<chrono::Utc>;

#[repr(C)]
pub struct State {
    prefix: [u8; 0x60],
    time: Date,
    other: [u8; 0x4e04 - 0x6c],
    post_only_until: Date,
}
#[repr(C)]
pub struct Status {
    pub messages: Option<Vec<String>>,
    pub millis: u64,
}
pub fn to_ms(time: Date) -> u64 {
    #[cfg(not(zoned))]
    let time = time.and_utc();
    time.timestamp_millis().max(0) as u64
}
#[no_mangle]
pub fn status(state: &State) -> Status {
    let mut messages = Vec::new();
    let time = state.time;
    #[cfg(inclusive)]
    let before = time <= state.post_only_until;
    #[cfg(not(inclusive))]
    let before = time < state.post_only_until;
    if before {
        messages.push(format!(
            "time={} before post_only_until_time={}",
            time, state.post_only_until
        ));
    }
    Status {
        messages: if messages.is_empty() {
            None
        } else {
            Some(messages)
        },
        millis: to_ms(time),
    }
}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Date>() == 12);
    assert!(offset_of!(State, time) == 0x60);
    assert!(offset_of!(State, post_only_until) == 0x4e04);
    assert!(size_of::<Status>() == 32 && offset_of!(Status, millis) == 24);
};
