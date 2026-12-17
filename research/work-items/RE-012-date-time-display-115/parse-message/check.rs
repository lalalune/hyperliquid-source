use chrono::{Datelike, NaiveDateTime, Timelike};
use parse_message::{Kind, foundation_parse_message, foundation_tagged_text};
fn verify(out: [u8; 32], owner: String, expected: &[u8]) {
    assert_eq!(owner.as_bytes(), expected);
    let mut want = [0xa5; 32];
    want[0] = 6;
    for (chunk, n) in
        want[8..]
            .chunks_exact_mut(8)
            .zip([expected.len(), owner.as_ptr().addr(), expected.len()])
    {
        chunk.copy_from_slice(&n.to_le_bytes());
    }
    assert_eq!(out, want);
}
fn main() {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    let mut messages = Vec::new();
    for (i, k) in Kind::ALL.into_iter().enumerate() {
        let table: usize = 0x45d8cc;
        let read = |a: usize| i32::from_le_bytes(elf[a..a + 4].try_into().unwrap());
        let case = table
            .checked_add_signed(read(table + 4 * i) as isize)
            .unwrap()
            - 4096;
        let len = read(case + 2) as usize;
        let va = (case + 4096 + 13)
            .checked_add_signed(read(case + 9) as isize)
            .unwrap();
        let bytes = &elf[va..va + len];
        let mut out = [0xa5; 32];
        let owner = foundation_parse_message(&mut out, k);
        verify(out, owner, bytes);
        messages.push(bytes);
    }
    let mut counts = [0usize; 8];
    let mut check = |text: &str| {
        let mut want = [0xa5; 32];
        let mut got = want;
        let owner = foundation_tagged_text(&mut got, text);
        match text.parse::<NaiveDateTime>() {
            Ok(v) => {
                let flags = elf[0x46be3b + v.year().rem_euclid(400) as usize];
                let packed = ((v.year() as u32) << 13) | (v.ordinal() << 4) | flags as u32;
                for (chunk, n) in want.chunks_exact_mut(4).zip([
                    0,
                    packed,
                    v.num_seconds_from_midnight(),
                    v.nanosecond(),
                ]) {
                    chunk.copy_from_slice(&n.to_le_bytes());
                }
                want[..4].copy_from_slice(&[9, 0xa5, 0xa5, 0xa5]);
                assert!(owner.is_none());
                assert_eq!(got, want, "{text:?}");
                counts[7] += 1;
            }
            Err(e) => {
                let k = e.kind() as u8;
                counts[k as usize] += 1;
                verify(got, owner.unwrap(), messages[k as usize]);
            }
        }
    };
    for y in [
        "-262144",
        "-262143",
        "-0001",
        "0",
        "100",
        "400",
        "1900",
        "2000",
        "2024",
        "+262142",
        "+262143",
        "99999",
        "+000000002000",
        "-2147483648",
        "+9223372036854775808",
    ] {
        for m in 0..=13 {
            for d in 0..=32 {
                for h in [0, 11, 12, 23, 24] {
                    for end in [
                        "0:0",
                        "59:60.98765432199",
                        "60:0",
                        "5:1.0Z",
                        "2:61",
                        "3:4.",
                        "3:4.5\u{2002}",
                    ] {
                        check(&format!(" {y} -{m}- {d} T {h}:{end}"));
                    }
                }
            }
        }
    }
    for base in [
        "2024-02-29T23:59:60.1234567890",
        "+12345-1-1T0:0:0",
        "1900-2-29T1:2:3",
    ] {
        for i in 0..=base.len() {
            check(&base[..i]);
            for c in (0u8..=127)
                .map(char::from)
                .chain(['\u{a0}', '\u{3000}', '🕐', '０'])
            {
                check(&format!("{}{c}{}", &base[..i], &base[i..]));
            }
        }
    }
    println!(
        "7 ELF message arms and full 32-byte comparisons by kind 0..6 and success {counts:?} total {}",
        counts.iter().sum::<usize>()
    );
}
