use node115_elf_altlink::DebugAltLink;

#[test]
fn first_separator_preserves_binary_suffix() {
    assert!(DebugAltLink::parse(b"").is_none());
    assert!(DebugAltLink::parse(b"unterminated").is_none());
    let payload = b"\xff\0a\0b\0";
    let link = DebugAltLink::parse(payload).unwrap();
    assert_eq!(link.filename, b"\xff");
    assert_eq!(link.expected_id, b"a\0b\0");
    assert_eq!(link.expected_id.as_ptr(), payload[2..].as_ptr());
}

#[test]
fn empty_note_is_present_and_stops_the_scan() {
    let file = b"\x04\0\0\0\0\0\0\0\x03\0\0\0GNU\0\x04\0\0\0\x01\0\0\0\x03\0\0\0GNU\0x";
    let mut header = [0; 64];
    header[4] = 7;
    header[32] = file.len() as u8;
    header[48] = 4;
    let empty = DebugAltLink::parse(b"\0").unwrap();
    assert!(empty.filename.is_empty());
    assert!(!empty.matches_candidate(file, &[]));
    assert!(empty.matches_candidate(file, &[header]));
    let second = DebugAltLink::parse(b"path\0x").unwrap();
    assert!(!second.matches_candidate(file, &[header]));
    header[24] = 16;
    header[32] -= 16;
    assert!(second.matches_candidate(file, &[header]));
}

/// The packet verifies the artifact digest and section location before this test.
#[test]
#[ignore = "requires the authenticated #115 capture"]
fn captured_note_mutations() {
    let file = std::fs::read(std::env::var_os("NODE115_CAPTURE").unwrap()).unwrap();
    let table = u64::from_le_bytes(file[40..48].try_into().unwrap()) as usize;
    let count = u16::from_le_bytes(file[60..62].try_into().unwrap()) as usize;
    let headers: Vec<[u8; 64]> = file[table..table + count * 64]
        .chunks_exact(64)
        .map(|h| h.try_into().unwrap())
        .collect();
    let mut payload = b"debug\0".to_vec();
    payload.extend_from_slice(&file[0x32c..0x340]);
    let link = DebugAltLink::parse(&payload).unwrap();
    assert!(link.matches_candidate(&file, &headers));
    let mut note = file[0x31c..0x340].to_vec();
    let mut record = headers[3];
    record[24..32].fill(0);
    assert!(link.matches_candidate(&note, &[record]));
    for i in 16..36 {
        note[i] ^= 1;
        assert!(!link.matches_candidate(&note, &[record]), "byte {i}");
        note[i] ^= 1;
    }
    for length in 0..20 {
        note[4] = length;
        assert!(!link.matches_candidate(&note, &[record]));
    }
    note[4] = 21;
    note.push(0);
    record[32] = 37;
    assert!(!link.matches_candidate(&note, &[record]));
    note[4] = 20;
    note[8] = 1;
    assert!(!link.matches_candidate(&note, &[record]));
    println!(
        "capture and rebased NOTE accepted, 20 byte flips, 21 length changes and wrong type rejected"
    );
}
