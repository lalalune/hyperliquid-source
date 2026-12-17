// SPDX-License-Identifier: MIT
// Independently authored from #115 instructions, not upstream source.
#[repr(C)]
pub struct TimerState {
    pub interval_secs: u64,
    pub interval_nanos: u32,
    pub opaque: [u8; 20],
    pub timer: *mut u8,
    pub allow_flag: u8,
    pub phase: u8,
}
#[repr(C)]
pub struct Activity {
    pub opaque0: [u8; 24],
    pub pending_nanos: u32,
    pub opaque1: [u8; 20],
    pub last_secs: i64,
    pub last_nanos: u32,
}
#[repr(C)]
pub struct Location { file: &'static str, line: u32, col: u32 }
static MISSING: Location = Location {file: "z_forks/hyper-fork/src/proto/h2/ping.rs", line:398,col:27};
// Observed standard-library panic Location; not a compiler-provenance claim.
static OVERFLOW: Location = Location {file:"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/time.rs",line:429,col:33};
unsafe extern "Rust" {
    fn reset_timer(timer: *mut u8, secs:i64, nanos:u32);
    fn fail(message: *const u8, len:usize, location: &'static Location) -> !;
}
#[no_mangle]
pub unsafe fn rearm(state: &mut TimerState, caller_flag: u8, activity: &Activity) {
    if state.phase == 0 {
        if caller_flag != 0 && state.allow_flag == 0 { return; }
    } else if state.phase == 1 || activity.pending_nanos != 1_000_000_000 {
        return;
    }
    state.phase = 1;
    if activity.last_nanos == 1_000_000_000 {
        let msg = "keep_alive expects last_read_at";
        fail(msg.as_ptr(),msg.len(),&MISSING)
    }
    let Some(mut secs) = activity.last_secs.checked_add_unsigned(state.interval_secs) else {
        let msg = "overflow when adding duration to instant";
        fail(msg.as_ptr(),msg.len(),&OVERFLOW)
    };
    let mut nanos = activity.last_nanos.wrapping_add(state.interval_nanos);
    if nanos >= 1_000_000_000 {
        secs = match secs.checked_add(1) {
            Some(s) => s,
            None => {let msg="overflow when adding duration to instant";fail(msg.as_ptr(),msg.len(),&OVERFLOW)}
        };
        nanos = nanos.wrapping_sub(1_000_000_000);
    }
    reset_timer(state.timer,secs,nanos);
}
