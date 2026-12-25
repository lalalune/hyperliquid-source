use super::*;
use std::mem::{offset_of, size_of};

#[test]
fn row_layout_and_epoch() {
    assert_eq!(size_of::<Ust>(), 64);
    assert_eq!(size_of::<Option<Flag>>(), 1);
    assert_eq!(size_of::<Time>(), 12);
    assert_eq!(
        [
            offset_of!(Ust, ln),
            offset_of!(Ust, R),
            offset_of!(Ust, C),
            offset_of!(Ust, P),
            offset_of!(Ust, no),
            offset_of!(Ust, r),
            offset_of!(Ust, t),
            offset_of!(Ust, a),
            offset_of!(Ust, s),
            offset_of!(Ust, f)
        ],
        [0, 8, 16, 24, 32, 40, 48, 60, 61, 62]
    );
    assert_eq!(Time::default().0.to_string(), "1970-01-01 00:00:00");
}

fn check(row: &Ust, map: &[u8], array: &[u8]) {
    assert_eq!(rmp_serde::to_vec_named(row).unwrap(), map);
    assert_eq!(rmp_serde::to_vec(row).unwrap(), array);
    for capacity in [0, 3, 256] {
        let mut s = Buffered::new(Vec::with_capacity(capacity));
        row.serialize(&mut s).unwrap();
        assert_eq!(s.into_inner(), array);
        let mut s = Buffered::new(Vec::with_capacity(capacity)).with_struct_map();
        row.serialize(&mut s).unwrap();
        assert_eq!(s.into_inner(), map);
    }
}

#[test]
fn all_omission_patterns() {
    // Independent wire examples cover every possible key subset and both
    // header formats. Signed negatives distinguish the C and P branches.
    let pairs: &[(&[u8], &[u8])] = &[
        (b"ln", &[0xcf, 255, 255, 255, 255, 255, 255, 255, 255]),
        (b"R", &[0xcc, 0x80]),
        (b"C", &[0xd0, 0xdf]),
        (b"P", &[0xd3, 0x80, 0, 0, 0, 0, 0, 0, 0]),
        (b"t", b"\xbd2024-06-30T12:34:56.123456789"),
        (b"no", &[0xcd, 1, 0]),
        (b"f", &[0xc3]),
        (b"r", &[0xce, 0, 1, 0, 0]),
        (b"a", b"\xa1u"),
        (b"s", b"\xa1v"),
    ];
    for mask in 0u16..1024 {
        let n = mask.count_ones() as u8;
        let mut map = vec![0x80 + n];
        let mut array = vec![0x90 + n];
        let bit = |j: u16| mask & (1u16 << j) != 0;
        for (j, &(k, v)) in pairs.iter().enumerate() {
            if bit(j as u16) {
                map.push(0xa0 + k.len() as u8);
                map.extend_from_slice(k);
                map.extend_from_slice(v);
                array.extend_from_slice(v);
            }
        }
        let row = Ust {
            ln: if bit(0) { u64::MAX } else { 0 },
            R: if bit(1) { 128 } else { 0 },
            C: if bit(2) { -33 } else { 0 },
            P: if bit(3) { i64::MIN } else { 0 },
            t: if bit(4) {
                Time(
                    chrono::NaiveDate::from_ymd_opt(2024, 6, 30)
                        .unwrap()
                        .and_hms_nano_opt(12, 34, 56, 123456789)
                        .unwrap(),
                )
            } else {
                Time::default()
            },
            no: if bit(5) { 256 } else { 0 },
            f: bit(6),
            r: if bit(7) { 65536 } else { 0 },
            a: if bit(8) {
                Abstraction::U
            } else {
                Abstraction::E
            },
            s: if bit(9) { Some(Flag::V) } else { None },
        };
        check(&row, &map, &array);
    }
}

#[test]
fn abstraction_and_flag_tags() {
    for (a, v) in [
        (Abstraction::E, b'e'),
        (Abstraction::I, b'i'),
        (Abstraction::Z, b'z'),
        (Abstraction::U, b'u'),
        (Abstraction::P, b'p'),
    ] {
        assert_eq!(rmp_serde::to_vec(&a).unwrap(), [0xa1, v]);
        let row = Ust {
            a,
            ..Default::default()
        };
        if a == Abstraction::E {
            check(&row, &[0x80], &[0x90]);
        } else {
            check(&row, &[0x81, 0xa1, b'a', 0xa1, v], &[0x91, 0xa1, v]);
        }
    }
    for (s, v) in [(Flag::S, b's'), (Flag::V, b'v')] {
        let row = Ust {
            s: Some(s),
            ..Default::default()
        };
        check(&row, &[0x81, 0xa1, b's', 0xa1, v], &[0x91, 0xa1, v]);
    }
    assert_ne!(rmp_serde::to_vec(&Some(true)).unwrap(), b"\xa1v");
    assert_ne!(rmp_serde::to_vec(&Some(false)).unwrap(), b"\xa1s");
}
