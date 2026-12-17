//! Read-precompile result text helper, recovered from node #115 at 0x58603e0.
//! Matches the scalar successful-output contract. CPU dispatch, native layout,
//! allocation failure and unwinding are not reproduced by this safe interface.

/// Format bytes as a lowercase, `0x`-prefixed string (including empty input).
/// Panics if the output cannot fit in a Rust allocation; allocation failure uses
/// the Rust allocator. Those failure mechanisms are not target identity claims.
pub fn format_result_bytes(input: &[u8]) -> String {
    let length = input
        .len()
        .checked_mul(2)
        .and_then(|n| n.checked_add(2))
        .filter(|n| *n <= isize::MAX as usize)
        .expect("hex output too large");
    let mut output = String::with_capacity(length);
    output.push_str("0x");
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for byte in input {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 15) as usize] as char);
    }
    output
}
