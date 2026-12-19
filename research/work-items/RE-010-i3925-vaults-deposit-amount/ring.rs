#[inline(never)]
pub fn append_amount(q: &mut VecDeque<(User, f64)>, row: (User, f64)) {
    q.push_back(row);
}

/// 12-byte, 4-aligned time value copied twice into a new follower.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time([u32; 3]);

/// 48-byte follower record.
#[repr(C)]
pub struct FollowerState {
    pub share: f64,
    a: u64,
    b: u64,
    first: Time,
    last: Time,
}

#[inline(never)]
pub fn append_follower(q: &mut VecDeque<(User, FollowerState)>, row: (User, FollowerState)) {
    q.push_back(row);
}
impl FollowerState {
    pub fn new(time: Time) -> Self {
        Self {
            share: 0.0,
            a: 0,
            b: 0,
            first: time,
            last: time,
        }
    }
}
