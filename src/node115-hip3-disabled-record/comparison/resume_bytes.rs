// Comparison boundary for the byte-aligned allocation behind a missing coin.
// The caller guarantees a nonempty allocation no larger than isize::MAX.
#[inline(never)]
unsafe fn allocate_bytes(n: usize) -> *mut u8 {
    let layout = unsafe { std::alloc::Layout::from_size_align_unchecked(n, 1) };
    unsafe { std::alloc::alloc(layout) }
}

#[inline(never)]
fn failed(align: usize, size: usize) -> ! {
    if align == 0 {
        panic!("capacity overflow")
    }
    std::alloc::handle_alloc_error(std::alloc::Layout::array::<u8>(size).unwrap())
}

#[inline(always)]
pub fn own_name(coin: &str) -> String {
    let n = coin.len();
    if n > isize::MAX as usize {
        failed(0, n)
    }
    // Mark the owned error construction for layout experiments. Replay
    // equalizes LLVM branch weights. No frequency profile is assumed.
    std::hint::cold_path();
    if n == 0 {
        return String::new();
    }
    // SAFETY: n is positive and fits the byte layout. The fresh global
    // allocation cannot alias the input. Copy all n UTF-8 bytes before
    // transferring ownership with the original alignment and capacity.
    unsafe {
        let buf = allocate_bytes(n);
        if buf.is_null() {
            failed(1, n);
        }
        core::ptr::copy_nonoverlapping(coin.as_ptr(), buf, n);
        String::from_raw_parts(buf, n, n)
    }
}
