//! MIT. Independent recovery of #115 0x613ba90..0x613bb3d.
//! Partial native views; valid initialized pointers required, no C++ lifetime claim.
#[repr(C)]
pub struct Builder {
    pub reserved_00: [u8; 16],
    pub buffer_len: u64,
    pub reserved_18: [u8; 40],
    pub estimate: u64,
    pub reserved_48: [u8; 40],
    pub utilization: f64,
    pub buckets: f64,
    pub annex: u8,
}
#[repr(C)]
pub struct Slice { pub data: *const u8, pub len: u64 }
#[repr(C)]
pub struct Policy {
    pub vtable: usize,
    pub target: u64,
    pub deviation: u64,
    pub align: u8,
    pub reserved_19: [u8; 7],
    pub builder: *const Builder,
}
unsafe extern "C" {
    fn estimate_after_kv(b: *const Builder, k: *const Slice, v: *const Slice) -> u64;
}
/// Returns the native low byte, preserving noncanonical annex bytes on early return.
/// FP invalid conversions assume masked x86 exceptions; exception flags excluded.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn flush_update(p: &Policy, k: &Slice, v: &Slice) -> u8 {
    let b = unsafe { &*p.builder };
    if b.buffer_len == 0 { return 0; }
    let mut current = b.estimate;
    let early = if b.annex == 0 { 1 } else { b.annex };
    if b.annex != 0 && b.utilization > 0.0 {
        let n = if b.buckets >= -2147483648.0 && b.buckets < 2147483648.0 {
            b.buckets as i32
        } else { i32::MIN };
        current = current.wrapping_add((n as u16 | 1) as u64 + 2);
    }
    if current >= p.target { return early; }
    if p.deviation == 0 { return 0; }
    let next = unsafe { estimate_after_kv(p.builder, k, v) };
    if p.align != 0 { (next.wrapping_add(5) > p.target) as u8 }
    else { (next > p.target && current > p.deviation) as u8 }
}
