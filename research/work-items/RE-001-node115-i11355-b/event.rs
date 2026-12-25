//! MIT. Model only the initialized prefix of a withdrawal event.
#[repr(C)]
pub struct Prefix {
    tag: u64,
    payload: [u64; 4],
}

/// # Safety
/// out must be aligned and writable for a Prefix. input must be aligned
/// and readable for four initialized words. Treat the payload as moved.
#[unsafe(no_mangle)]
pub unsafe fn withdrawal_event(out: *mut Prefix, input: *const [u64; 4]) -> *mut Prefix {
    unsafe {
        (&raw mut (*out).payload).write(input.read());
        (&raw mut (*out).tag).write((1 << 63) | 19);
    }
    out
}

#[test]
fn distinct_lanes_and_guard_words() {
    let input = [u64::MAX, 0, 1 << 63, 0x0123456789abcdef];
    let mut words = [42u64; 7];
    let out = words[1..].as_mut_ptr().cast();
    assert_eq!(unsafe { withdrawal_event(out, &input) }, out);
    assert_eq!(words, [42, 0x8000000000000013, input[0], input[1], input[2], input[3], 42]);
}
