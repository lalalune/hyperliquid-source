// SPDX-License-Identifier: MIT
#![no_std]

/// Reconstructed string field visitor. Output is a two-byte result prefix.
/// Safety: out must point to two writable bytes, disjoint from input.
#[no_mangle]
#[inline(never)]
pub unsafe fn template_field(out: *mut u8, input: &str) {
    let field = match input {
        "id" => 0,
        "role" => 1,
        "nameAndDescription" => 2,
        "keywordToHint" => 3,
        _ => 4,
    };
    out.add(1).write(field);
    out.write(0);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check(input: &str, expected: u8) {
        let mut out = [0xa5u8; 4];
        unsafe { template_field(out.as_mut_ptr().add(1), input) };
        assert_eq!(out, [0xa5, 0, expected, 0xa5], "input={input:?}");
    }
    #[test]
    fn accepted_fields_and_every_ascii_substitution() {
        // Expected discriminants read from the target's immediate writes.
        for (field, tag) in [("id", 0), ("role", 1), ("nameAndDescription", 2), ("keywordToHint", 3)] {
            check(field, tag);
            for pos in 0..field.len() {
                for value in 0..128u8 {
                    if value == field.as_bytes()[pos] { continue; }
                    let mut mutated = [0u8; 18];
                    mutated[..field.len()].copy_from_slice(field.as_bytes());
                    mutated[pos] = value;
                    check(core::str::from_utf8(&mutated[..field.len()]).unwrap(), 4);
                }
            }
        }
    }
    #[test]
    fn lengths_prefixes_suffixes_and_utf8() {
        let zeros = [0u8; 256];
        for length in 0..=256 { check(core::str::from_utf8(&zeros[..length]).unwrap(), 4); }
        for field in ["id", "role", "nameAndDescription", "keywordToHint"] {
            for length in 0..field.len() { check(&field[..length], 4); }
            let mut extended = [0u8; 19];
            extended[..field.len()].copy_from_slice(field.as_bytes());
            check(core::str::from_utf8(&extended[..field.len()+1]).unwrap(), 4);
        }
        for s in ["ID", "Role", "name_and_description", "keyword_to_hint", "é", "名", "💡", "i\0", "id\n"] { check(s, 4); }
    }
}
