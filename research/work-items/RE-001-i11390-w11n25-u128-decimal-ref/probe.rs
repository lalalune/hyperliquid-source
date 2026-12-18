// SPDX-License-Identifier: MIT
use core::mem::MaybeUninit;
#[inline(never)]
fn decimal_digits(mut value: u128, buffer: &mut [MaybeUninit<u8>]) -> usize {
    let mut cursor = buffer.len();
    loop {
        cursor -= 1;
        buffer[cursor].write(b'0' + (value % 10) as u8);
        value /= 10;
        if value == 0 { return cursor; }
    }
}
#[no_mangle]
pub fn recovered(value: &&u128, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let mut buffer = [MaybeUninit::<u8>::uninit(); 39];
    let cursor = decimal_digits(**value, &mut buffer);
    let length = 39 - cursor;
    // decimal_digits always writes ASCII decimal into this suffix.
    let digits = unsafe {
        core::str::from_utf8_unchecked(core::slice::from_raw_parts(
            buffer.as_ptr().add(cursor).cast::<u8>(), length))
    };
    f.pad_integral(true, "", digits)
}

// Preserve the general helper ABI for independent offline tests.
#[no_mangle]
pub fn decimal_service(value: u128, buffer: &mut [MaybeUninit<u8>]) -> usize {
    decimal_digits(value, buffer)
}
