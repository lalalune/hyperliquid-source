//! Observed #115 entry layout. Only read active words, including the low
//! 32 bits of each tag. The allocator is supplied by the final link.
use node115_risk_adl_slice_drop::Entry;

unsafe extern "C" {
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline(always)]
unsafe fn release(base: *mut u8, offset: usize) {
    let capacity = base.add(offset).cast::<usize>().read();
    if capacity == 1 << 63 || capacity == 0 {
        return;
    }
    let ptr = base.add(offset + 8).cast::<*mut u8>().read();
    _rjem_sdallocx(ptr, capacity.wrapping_mul(32), 0);
}

/// # Safety
/// Pass a live, exclusively held Entry that will not be dropped again.
/// Active, nonempty slots must own distinct live allocations of the indicated
/// sizes in the linked allocator. Leave the outer storage to the caller.
#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn entry_drop(entry: *mut Entry) {
    let base = entry.cast::<u8>();
    release(base, 184);
    if base.add(48).cast::<u32>().read() != 2 {
        release(base, 88);
    }
    release(base, 472);
    if base.add(336).cast::<u32>().read() != 2 {
        release(base, 376);
    }
}
