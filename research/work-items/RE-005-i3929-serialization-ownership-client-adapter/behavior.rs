// MIT. Only independently compiled Rust is executed by this test.
extern "C" {
    fn client_adapter(out: *mut u8, reader: *mut u8) -> *mut u8;
}
#[no_mangle]
unsafe extern "C" fn decode_client(out: *mut u8, reader: *mut u8) {
    let tag = *reader;
    if tag == 18 {
        // Deliberately leave inactive temporary bytes uninitialized.
        *out = tag;
        core::ptr::copy_nonoverlapping(reader.add(8), out.add(8), 16);
    } else {
        core::ptr::copy_nonoverlapping(reader, out, 32);
    }
}
#[test]
fn result_footprint_all_tags_alignments_and_canaries() {
    let mut cases = 0;
    for tag in 0..=255u8 {
        for alignment in 0..16usize {
            for fill in [0u8, 0x55, 0xaa, 0xff] {
                let mut input = [0u8; 32];
                for (i, byte) in input.iter_mut().enumerate() {
                    *byte = (i as u8).wrapping_mul(29).wrapping_add(tag);
                }
                input[0] = tag;
                let saved = input;
                let mut output = [fill; 80];
                let offset = 16 + alignment;
                let destination = unsafe { output.as_mut_ptr().add(offset) };
                let returned = unsafe { client_adapter(destination, input.as_mut_ptr()) };
                assert_eq!(returned, destination);
                assert_eq!(input, saved);
                for i in 0..80 {
                    let written = if (offset..offset+32).contains(&i) {
                        let field = i-offset;
                        tag != 18 || field == 0 || (8..24).contains(&field)
                    } else { false };
                    assert_eq!(output[i], if written { input[i-offset] } else { fill },
                        "tag={tag}, alignment={alignment}, index={i}");
                }
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 16384);
    println!("16384 cases: all tags, 16 output offsets, 4 canaries");
}
