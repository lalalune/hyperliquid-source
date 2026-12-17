//! Independently authored MIT recovery of #115 ELF VA 0x6129b10..0x6129c0d.
//! Native field offsets only; not a complete C++ BlockBuilder type.
#[repr(C)]
pub struct EstimateState {
    pub interval: i32,
    pub share_keys: u8,
    pub delta: u8,
    pub reserved_06: [u8; 58],
    pub estimate: u64,
    pub counter: i32,
    pub reserved_4c: [u8; 36],
    pub utilization: f64,
    pub buckets: f64,
    pub annex: u8,
}

#[repr(C)]
pub struct LengthSlice {
    pub data: *const u8,
    pub len: u64,
}

#[inline(always)]
fn groups(mut n: u64) -> u64 {
    let mut count = 1;
    while n > 127 {
        n >>= 7;
        count += 1;
    }
    count
}

/// Input slice pointers are never dereferenced. Arithmetic wraps at 64 bits.
/// Models masked-invalid x86 CVTTSD2SI results; does not reproduce FP exceptions.
#[unsafe(no_mangle)]
pub extern "C" fn estimate_after_kv(
    s: &EstimateState,
    key: &LengthSlice,
    value: &LengthSlice,
) -> u64 {
    let annex = if s.annex != 0 && s.utilization > 0.0 {
        let truncated = if s.buckets >= -2147483648.0 && s.buckets < 2147483648.0 {
            s.buckets as i32
        } else {
            i32::MIN
        };
        ((truncated as u16 | 1) as u64) + 2
    } else {
        0
    };
    let restart = s.counter >= s.interval;
    let delta = s.delta != 0 && !restart;
    let value_term = if delta { value.len >> 1 } else { value.len };
    let total = s
        .estimate
        .wrapping_add(key.len)
        .wrapping_add(annex)
        .wrapping_add(value_term)
        .wrapping_add(if restart { 8 } else { 4 })
        .wrapping_add(groups(key.len));
    // Short-key delta path returns before the exact-one flag comparison.
    if delta && (key.len <= 127 || s.delta == 1) {
        total
    } else {
        total.wrapping_add(groups(value.len))
    }
}
