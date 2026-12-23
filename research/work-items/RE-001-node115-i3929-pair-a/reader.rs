// SPDX-License-Identifier: MIT
// Reader replacement for RE-012-node115-m-info-api-a. Keep its ABI and fixtures.
// These hints select a block layout for comparison. They imply no measured rates.
#[inline(always)]
unsafe fn reserve(count: usize, bytes: usize) -> Result<Rows, usize> {
    if bytes > isize::MAX as usize - 7 {
        return Err(0);
    }
    std::hint::cold_path();
    if bytes == 0 {
        return Ok(Rows::empty());
    }
    let base = seams::malloc(bytes);
    if base.is_null() {
        return Err(8);
    }
    Ok(Rows {
        capacity: count,
        base: base.cast(),
        len: 0,
    })
}

/// Requires a live state, key, valid input slice and compatible helper ABI.
#[no_mangle]
pub unsafe fn reader(state: *const u8, key: *const u8) -> Rows {
    let Some(src) = seams::get(state.add(0x46a8), key).as_ref() else {
        #[cfg(not(no_miss_hint))]
        std::hint::cold_path();
        return Rows::empty();
    };
    let end = src.data.add(src.len);
    let bytes = src.len.wrapping_mul(64);
    let mut rows = reserve(src.len, bytes).unwrap_or_else(|align| seams::fail(align, bytes));
    let base = rows.base;
    let len = &raw mut rows.len;
    let mut sink = std::mem::MaybeUninit::<Sink>::uninit();
    let s = sink.as_mut_ptr();
    (*s).base = base;
    (*s).len = len;
    (*s).written = 0;
    seams::fold(src.data, end, &mut *s);
    rows
}

#[test]
fn first_oversized_allocation() {
    // Exercise the allocation guard directly, without constructing a fake slice.
    let n = 1usize << 57;
    assert!(matches!(unsafe { reserve(n, n * 64) }, Err(0)));
}
