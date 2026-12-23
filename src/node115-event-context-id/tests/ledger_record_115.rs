#[path = "../ledger_record.rs"]
mod ledger_record;
use ledger_record::{write_record, Capture, Outcome};

#[test]
fn disabled_before_bounds_and_no_send_on_bad_index() {
    let mut row = [0; 0x35];
    let mut out = [0xa5; 0xf8];
    for index in [0u64, 1, 1 << 63, u64::MAX] {
        row[24..32].copy_from_slice(&index.to_le_bytes());
        for sink in [0, (1 << 63) - 1, 1 << 63, (1 << 63) + 1, u64::MAX] {
            let result = write_record(sink, Capture::First(&row), &[0; 0x6c], &[], &mut out);
            assert_eq!(
                result,
                if sink == 1 << 63 {
                    Outcome::Disabled
                } else {
                    Outcome::MissingToken(index)
                }
            );
            assert_eq!(out, [0xa5; 0xf8]);
        }
    }
}

#[test]
fn frozen_identifiers_and_defined_writes() {
    for line in include_str!("cases.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        if f[5] != "0" {
            continue;
        }
        let mut ctx = [0xa5; 0x6c];
        for (off, value) in [(40, f[3]), (8, f[4])] {
            ctx[off..off + 8]
                .copy_from_slice(&u64::from_str_radix(value, 16).unwrap().to_le_bytes());
        }
        let id: [u8; 32] =
            std::array::from_fn(|i| u8::from_str_radix(&f[9][2 * i..2 * i + 2], 16).unwrap());
        for tag in [0u32, 1, 257, u32::MAX] {
            ctx[..4].copy_from_slice(&tag.to_le_bytes());
            for variant in 0..3u8 {
                for flag in [0, 1, 255] {
                    let mut row = std::array::from_fn::<_, 0x4a, _>(|i| i as u8);
                    let a = if variant == 0 { 16 } else { 0 };
                    row[a..a + 8].copy_from_slice(&12345u64.to_le_bytes());
                    row[a + 8..a + 16].copy_from_slice(&1u64.to_le_bytes());
                    let m = if variant == 1 { 72 } else { 52 };
                    row[m] = f[2].parse().unwrap();
                    row[m + 1] = flag;
                    let capture = match variant {
                        0 => Capture::First(row[..53].try_into().unwrap()),
                        1 => Capture::Second(&row),
                        _ => Capture::Third(row[..54].try_into().unwrap()),
                    };
                    let mut out = [0xcc; 248];
                    let mut table = [[0; 344]; 2];
                    table[1][73] = 2;
                    assert_eq!(
                        write_record(0, capture, &ctx, &table, &mut out),
                        Outcome::Sent
                    );
                    let mut expected = [0xcc; 248];
                    expected[..8].copy_from_slice(&[variant, 0, 0, 0, 0, 0, 0, 128]);
                    expected[8..16].copy_from_slice(&123.45f64.to_le_bytes());
                    expected[16..36].copy_from_slice(&row[32..52]);
                    if variant == 1 {
                        expected[36..56].copy_from_slice(&row[52..72]);
                        expected[56] = flag;
                    }
                    if variant == 2 {
                        expected[36] = flag;
                    }
                    expected[200..232].copy_from_slice(
                        if tag == 1 && (variant != 2 || flag == 0) {
                            &id
                        } else {
                            &[0; 32]
                        },
                    );
                    expected[232..244].fill(0xa5);
                    assert_eq!(out, expected);
                }
            }
        }
    }
}
