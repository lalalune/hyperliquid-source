use node115_certificate_caller::{Attachment, HeaderLengthMismatch, RetainedRow};
use std::cell::RefCell;

const NO_PROOF: [u8; 8] = (1u64 << 63).to_le_bytes();
const ABSENT: [u8; 8] = ((1u64 << 63) + 1).to_le_bytes();
const OK: [u8; 72] = [46; 72];
const CANARY: [u8; 72] = [0xac; 72];

fn tagged(tag: u8) -> [u8; 72] {
    let mut out = CANARY;
    out[0] = tag;
    out
}

#[test]
fn attachments_before_list_and_missing_proof() {
    let bytes: Vec<_> = (0..272).map(|i| i as u8).collect();
    let mut entries: Vec<_> = include_str!("attachments.txt")
        .lines()
        .map(|line| {
            let (n, hash) = line.split_once(' ').unwrap();
            Attachment {
                bytes: &bytes[..n.parse::<usize>().unwrap()],
                digest: std::array::from_fn(|i| {
                    u8::from_str_radix(&hash[2 * i..2 * i + 2], 16).unwrap()
                }),
            }
        })
        .collect();
    let mut header: Vec<_> = entries.iter().map(|a| a.digest).collect();
    let run = |last: u8, count: u64, h: &[[u8; 32]], a: &[Attachment<'_>]| {
        let mut owner = [0; 0x368];
        owner[32..40].copy_from_slice(&count.to_le_bytes());
        owner[0x188..0x190].copy_from_slice(&NO_PROOF);
        let mut desc = [0; 50];
        desc[49] = last;
        let mut out = CANARY;
        let result = RetainedRow {
            owner: &owner,
            descriptor: &desc,
        }
        .replay(
            &mut out,
            h,
            a,
            |_| OK,
            |_| panic!(),
            |_| panic!(),
            1,
            || panic!(),
        );
        result.map(|_| out)
    };
    assert_eq!(run(0, 5, &header, &entries), Ok(tagged(46)));
    assert_eq!(run(1, 5, &header, &entries), Ok(tagged(27)));
    assert_eq!(run(1, 5, &[], &entries), Err(HeaderLengthMismatch));
    assert_eq!(run(1, 0, &[], &entries), Ok(tagged(25)));
    header.swap(0, 4);
    assert_eq!(run(1, 5, &header, &entries), Ok(tagged(25)));
    for row in 0..5 {
        for i in 0..32 {
            entries[row].digest[i] ^= 1;
            let mut expected = tagged(24);
            expected[1..33].copy_from_slice(&entries[row].digest);
            assert_eq!(run(1, 0, &[], &entries), Ok(expected));
            entries[row].digest[i] ^= 1;
        }
    }
}

#[test]
fn proof_handoff_and_saturating_rounds() {
    let forwarded = std::array::from_fn(|i| i as u8);
    for direct in [true, false] {
        for (original, child, tag) in [
            (0, 1, 46),
            (0, 0, 31),
            (u64::MAX - 2, u64::MAX, 46),
            (u64::MAX - 1, u64::MAX - 1, 46),
            (u64::MAX, u64::MAX, 46),
            (u64::MAX, 0, 31),
        ] {
            for failure in 0..5 {
                let mut owner = [0; 0x368];
                let mut desc = [0; 50];
                desc[49] = 1;
                if direct {
                    owner[40..48].copy_from_slice(&ABSENT);
                    owner[96..104].copy_from_slice(&original.to_le_bytes());
                    desc[..8].copy_from_slice(&original.to_le_bytes());
                } else {
                    // Extra QC supplies the comparison round (zero), timeout supplies the successor.
                    owner[0xb0..0xb8].copy_from_slice(&original.to_le_bytes());
                }
                let proof = &mut owner[0x188..];
                proof[24..32].copy_from_slice(&ABSENT);
                proof[80..88].copy_from_slice(&child.to_le_bytes());
                proof[0x68..0x88].fill(if failure == 3 { 9 } else { 1 });
                proof[0x1c0..].fill(if failure == 4 { 9 } else { 2 });
                let events = RefCell::new(String::new());
                let mut out = CANARY;
                RetainedRow {
                    owner: &owner,
                    descriptor: &desc,
                }
                .replay(
                    &mut out,
                    &[],
                    &[],
                    |b| {
                        if std::ptr::eq(b, &owner[16..0x188]) {
                            events.borrow_mut().push('S');
                            return OK;
                        }
                        assert!(std::ptr::eq(b, &owner[0x188..]));
                        events.borrow_mut().push('C');
                        if failure == 1 { forwarded } else { OK }
                    },
                    |b| {
                        assert!(std::ptr::eq(b, &owner[0x300..]));
                        events.borrow_mut().push('N');
                        if failure == 2 { forwarded } else { OK }
                    },
                    |b| {
                        if std::ptr::eq(b, &owner[16..0x188]) {
                            events.borrow_mut().push('P');
                            return [1; 32];
                        }
                        assert!(std::ptr::eq(b, &owner[0x188..]));
                        events.borrow_mut().push('D');
                        [2; 32]
                    },
                    3,
                    || events.borrow_mut().push('W'),
                )
                .unwrap();
                let (expected, order) = match failure {
                    1 => (forwarded, "SPC"),
                    2 => (forwarded, "SPCN"),
                    3 => (tagged(29), "SPCN"),
                    4 => (tagged(30), "SPCNDWD"),
                    _ => (tagged(tag), "SPCND"),
                };
                assert_eq!(out, expected);
                assert_eq!(events.into_inner(), order);
            }
        }
    }
}
