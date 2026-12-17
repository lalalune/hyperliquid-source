use chrono::{Datelike, NaiveDateTime, Timelike};
use owned_stamp::{StampError, foundation_owned_stamp, foundation_stamp_error};
use parse_message::Kind;

fn verify(owner: &StampError, expected: &[u8]) -> usize {
    assert_eq!(owner.message.as_bytes(), expected);
    let address = core::ptr::from_ref(owner);
    // Local test only. The pinned 64-bit layout fills all 40 bytes with
    // initialized fields, including the two words of the boxed slice.
    let words = unsafe { address.cast::<[usize; 5]>().read() };
    assert_eq!(
        words,
        [0, owner.message.as_ptr().addr(), expected.len(), 0, 0]
    );
    address.addr()
}
fn main() {
    let elf = std::fs::read("artifacts/node/115/hl-node").unwrap();
    let mut messages = Vec::new();
    for (i, k) in Kind::ALL.into_iter().enumerate() {
        let table: usize = 0x468764;
        let read = |a: usize| i32::from_le_bytes(elf[a..a + 4].try_into().unwrap());
        let case = table
            .checked_add_signed(read(table + 4 * i) as isize)
            .unwrap()
            - 4096;
        let len = read(case + 1) as usize;
        let va = (case + 4096 + 12)
            .checked_add_signed(read(case + 8) as isize)
            .unwrap();
        let bytes = &elf[va..va + len];
        assert!(!bytes.windows(9).any(|w| w == &elf[0x945f99..0x945fa2]));
        verify(&foundation_stamp_error(k), bytes);
        messages.push(bytes);
    }
    let mut counts = [0usize; 8];
    let mut check = |text: &str| {
        let mut want = [0xa5; 16];
        let mut got = want;
        let owner = foundation_owned_stamp(&mut got, text);
        match text.parse::<NaiveDateTime>() {
            Ok(v) => {
                assert!(owner.is_none());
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
                counts[7] += 1;
            }
            Err(e) => {
                let k = e.kind() as u8;
                counts[k as usize] += 1;
                want[..4].copy_from_slice(&1u32.to_le_bytes());
                want[8..].copy_from_slice(
                    &verify(owner.as_deref().unwrap(), messages[k as usize]).to_le_bytes(),
                );
            }
        }
        assert_eq!(got, want, "{text:?}");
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
        "full 16-byte comparisons by kind 0..6 and success {counts:?} total {}",
        counts.iter().sum::<usize>()
    );
}
