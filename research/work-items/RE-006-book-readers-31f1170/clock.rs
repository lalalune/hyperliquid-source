// Linux x86-64 link support for the state harness' BolePool clock.
// Its only argument in locus.rs is a zero epoch. Not part of the comparison.
#[repr(C)]
struct Timespec { sec: i64, nsec: i64 }

extern "C" {
    fn clock_gettime(clock: i32, out: *mut Timespec) -> i32;
}

#[no_mangle]
pub fn unix_millis(since: &u64) -> u64 {
    let mut t = Timespec { sec: 0, nsec: 0 };
    // CLOCK_REALTIME, caller-owned aligned storage for the Linux timespec.
    if unsafe { clock_gettime(0, &mut t) } != 0 || t.sec < 0 {
        return 0;
    }
    (t.sec as u64).saturating_mul(1000)
        .saturating_add((t.nsec as u64) / 1_000_000)
        .saturating_sub(*since)
}
