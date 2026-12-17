//! Target-grounded boundary and adversarial tests for node #115
//! ELF64 little-endian GNU build-id scan (`RE-002-elf-build-id-115`, `#3906`).

use node115_elf_build_id::build_id;

fn make_shdr(sh_type: u32, offset: u64, size: u64, align: u64) -> [u8; 64] {
    let mut h = [0u8; 64];
    h[4..8].copy_from_slice(&sh_type.to_le_bytes());
    h[24..32].copy_from_slice(&offset.to_le_bytes());
    h[32..40].copy_from_slice(&size.to_le_bytes());
    h[48..56].copy_from_slice(&align.to_le_bytes());
    h
}

fn append_note(buf: &mut Vec<u8>, name: &[u8], desc: &[u8], kind: u32, align: usize) {
    buf.extend_from_slice(&(name.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(desc.len() as u32).to_le_bytes());
    buf.extend_from_slice(&kind.to_le_bytes());
    buf.extend_from_slice(name);
    while buf.len() % align != 0 {
        buf.push(0);
    }
    buf.extend_from_slice(desc);
    while buf.len() % align != 0 {
        buf.push(0);
    }
}

#[test]
fn extracts_gnu_build_id_for_align4_and_align8_and_skips_other_notes() {
    let mut file = Vec::new();
    append_note(&mut file, b"GNU\0", &[1, 2, 3, 4], 1, 4); // ABI tag, not build-id (kind 3)
    append_note(&mut file, b"OTHER\0", &[9, 9], 3, 4);
    let expected = [0xde, 0xad, 0xbe, 0xef, 0x11, 0x50];
    append_note(&mut file, b"GNU\0", &expected, 3, 4);

    let shdrs = [
        make_shdr(1, 0, file.len() as u64, 4), // SHT_PROGBITS -> ignored
        make_shdr(7, 0, file.len() as u64, 4), // SHT_NOTE
    ];
    assert_eq!(build_id(&file, &shdrs), Some(expected.as_slice()));

    // 8-byte aligned note section with valid empty descriptor
    let mut file8 = Vec::new();
    append_note(&mut file8, b"GNU\0", b"", 3, 8);
    let shdrs8 = [make_shdr(7, 0, file8.len() as u64, 8)];
    assert_eq!(build_id(&file8, &shdrs8), Some(&[][..]));
}

#[test]
fn rejects_bad_alignment_overflow_and_abandoned_malformed_section_falls_through() {
    let mut good_note = Vec::new();
    let expected = [0xaa, 0xbb, 0xcc];
    // Omit trailing padding after final matching descriptor (allowed per contract)
    good_note.extend_from_slice(&4u32.to_le_bytes());
    good_note.extend_from_slice(&(expected.len() as u32).to_le_bytes());
    good_note.extend_from_slice(&3u32.to_le_bytes());
    good_note.extend_from_slice(b"GNU\0");
    good_note.extend_from_slice(&expected);

    // Malformed first note section (name_length > remaining)
    let mut file = vec![0xff, 0xff, 0x00, 0x00, 0, 0, 0, 0, 3, 0, 0, 0];
    let good_off = file.len() as u64;
    file.extend_from_slice(&good_note);

    let shdrs = [
        make_shdr(7, 0, 12, 16),                                    // unsupported align 16
        make_shdr(7, u64::MAX - 4, 16, 4),                          // offset+size overflow
        make_shdr(7, 0, 12, 4),                                     // malformed note abandons section
        make_shdr(7, good_off, good_note.len() as u64, 1),          // align <= 4 -> 4
    ];
    assert_eq!(build_id(&file, &shdrs), Some(expected.as_slice()));
    assert_eq!(build_id(&file, &shdrs[..3]), None);
}
