// Check ELF64 RELA equations independently of the compiler object and target bytes.
use std::fs;
#[test]
fn complete_fde() {
    let raw = fs::read("body").unwrap();
    let target = fs::read("target").unwrap();
    let rel = fs::read_to_string("relocs").unwrap();
    let entries: Vec<_> = rel.lines().filter(|l| l.contains("R_X86_64_")).collect();
    assert_eq!(entries.len(), 6);
    let mut linked = raw.clone();
    let mut closure = None;
    for line in entries {
        let v: Vec<_> = line.split_whitespace().collect();
        let off = usize::from_str_radix(v[0], 16).unwrap();
        let name = v[2].strip_suffix("-0x0000000000000004").unwrap();
        let dest: i64 = match (v[1], name) {
            ("R_X86_64_GOTPCREL", "_rjem_malloc") => 0x64df480,
            ("R_X86_64_GOTPCREL", "_rjem_sdallocx") => 0x64df4a0,
            ("R_X86_64_GOTPCREL", s) if s.contains("raw_vec12handle_error") => 0x64df498,
            ("R_X86_64_PLT32", "_Unwind_Resume") => 0x63f0a50,
            ("R_X86_64_PLT32", s) if s.contains("NeverShortCircuit") && s.contains("wrap_mut") => {
                assert_eq!(*closure.get_or_insert(s), s);
                0x2c81080
            }
            _ => panic!("unexpected relocation {line}"),
        };
        assert_eq!(&raw[off..off + 4], &[0; 4]);
        let disp = i32::try_from(dest - 4 - (0x237c590 + off as i64)).unwrap();
        linked[off..off + 4].copy_from_slice(&disp.to_le_bytes());
    }
    let differences = |x: &[u8]| x.iter().zip(&target).filter(|(a, b)| a != b).count();
    println!(
        "raw differences = {}, ELF RELA differences = {}",
        differences(&raw),
        differences(&linked)
    );
    assert_eq!(linked.len(), 340);
    assert_eq!(linked, target);
    linked[0] ^= 1;
    assert_eq!(differences(&linked), 1);
}
