use node115_elf_build_id::build_id;
// RE-002-elf-build-id-115, 0x5c948e0. The final note lacks tail padding.
#[test]
fn malformed_section_does_not_hide_unpadded_gnu_note() {
    let file = b"\x05\0\0\0\x03\0\0\0\x03\0\0\0GNU\0\0_______abc";
    let mut header = [0; 64];
    header[4] = 7;
    header[32] = file.len() as u8;
    header[48] = 8;
    let mut short = header;
    short[32] -= 1;
    let mut invalid = header;
    invalid[48] = 16;
    assert_eq!(build_id(file, &[short, invalid]), None);
    assert_eq!(build_id(file, &[short, invalid, header]), Some(&file[24..]));
    let mut corrupt = *file;
    corrupt[14] = b'X';
    assert_eq!(build_id(&corrupt, &[header]), None);
}
