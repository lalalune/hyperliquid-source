//! Rows interpreted from node #115 0x61da8b0 (RE-001-node115-even-leaf-emulation).

use node115_buffer_hash32::node115_buffer_hash32;

#[repr(align(4))]
struct Aligned([u8; 128]);

#[test]
fn hashes_match_target_rows() {
    let mut data = Aligned([0; 128]);
    let mut state = 0x61da8b0_u64;
    for byte in &mut data.0 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        *byte = (state >> 24) as u8;
    }
    let mut checked = 0;
    for row in include_str!("target_emulation.tsv").lines().skip(1) {
        let field: Vec<&str> = row.split('\t').collect();
        let length = field[1].parse::<usize>().unwrap();
        let input = match field[0] {
            "null" => std::ptr::null(),
            align => data.0[align.parse().unwrap()..][..length].as_ptr(),
        };
        // SAFETY: the slice above covers `length` bytes; a null input ignores its length.
        let hash = unsafe { node115_buffer_hash32(input, length, field[2].parse().unwrap()) };
        assert_eq!(hash, field[3].parse().unwrap(), "{row}");
        checked += 1;
    }
    assert_eq!(checked, 988);
}
