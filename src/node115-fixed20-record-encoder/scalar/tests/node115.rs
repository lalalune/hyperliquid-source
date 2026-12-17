use node115_fixed20_varint_buffer_writer::write_u64;
// RE-005-varint-buffer-writer-115, 0x5822910.
#[test]
fn append_preserves_prefix_across_all_width_transitions() {
    let mut bytes = vec![0xa5];
    for n in [250, 251, 65535, 65536, 0xffff_ffff, 0x1_0000_0000] {
        write_u64(&mut bytes, n).unwrap();
    }
    assert_eq!(
        bytes,
        [
            0xa5, 250, 251, 251, 0, 251, 255, 255, 252, 0, 0, 1, 0, 252, 255, 255, 255, 255, 253,
            0, 0, 0, 0, 1, 0, 0, 0
        ]
    );
}
