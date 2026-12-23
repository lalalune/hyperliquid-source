//! Adversarial #3911 boundary tests for node115-ipv6-groups.

use node115_ipv6_groups::{Groups, read_groups};

#[test]
fn hex_case_width_and_five_digit_refusal_preserve_cursor_and_sentinels() {
    let mut out = [0xBEEFu16; 8];
    let mut cur: &[u8] = b"0:aB1f:FFFF:12345:cafe";
    let res = read_groups(&mut cur, &mut out, 8);
    assert_eq!(
        res,
        Groups {
            count: 3,
            ipv4_tail: false,
        }
    );
    assert_eq!(&out[..3], &[0x0000, 0xAB1F, 0xFFFF]);
    assert_eq!(&out[3..], &[0xBEEF; 5]);
    // Separator before the rejected 5-digit group must remain unconsumed.
    assert_eq!(cur, b":12345:cafe");
}

#[test]
fn ipv4_tail_requires_two_slots_and_rejects_leading_zeros_or_overflow() {
    // Valid IPv4 tail when capacity - count == 2
    let mut out = [0x5A5Au16; 8];
    let mut cur: &[u8] = b"fe80:192.168.1.255";
    let res = read_groups(&mut cur, &mut out, 3);
    assert_eq!(
        res,
        Groups {
            count: 3,
            ipv4_tail: true,
        }
    );
    assert_eq!(&out[..3], &[0xFE80, 0xC0A8, 0x01FF]);
    assert_eq!(&out[3..], &[0x5A5A; 5]);
    assert!(cur.is_empty());

    // Only 1 slot remaining -> cannot parse IPv4 tail; parses leading hex digits "192" instead
    let mut out1 = [0x5A5Au16; 8];
    let mut cur1: &[u8] = b"fe80:192.168.1.255";
    let res1 = read_groups(&mut cur1, &mut out1, 2);
    assert_eq!(
        res1,
        Groups {
            count: 2,
            ipv4_tail: false,
        }
    );
    assert_eq!(&out1[..2], &[0xFE80, 0x0192]);
    assert_eq!(cur1, b".168.1.255");

    // Leading zero octet ("01") and >255 ("256") fail IPv4 and fall back cleanly to hex
    for (input, expected_first, expected_tail) in [
        (&b"01.2.3.4"[..], 0x0001u16, &b".2.3.4"[..]),
        (&b"256.0.0.1"[..], 0x0256u16, &b".0.0.1"[..]),
        (&b"0001.0.0.1"[..], 0x0001u16, &b".0.0.1"[..]),
    ] {
        let mut o = [0x1111u16; 8];
        let mut c = input;
        let r = read_groups(&mut c, &mut o, 8);
        assert_eq!(
            r,
            Groups {
                count: 1,
                ipv4_tail: false,
            }
        );
        assert_eq!(o[0], expected_first);
        assert_eq!(&o[1..], &[0x1111; 7]);
        assert_eq!(c, expected_tail);
    }
}

#[test]
fn zero_capacity_and_trailing_or_double_colon_rollback() {
    let mut out = [0xCAFEu16; 8];
    let mut cur: &[u8] = b"1:2:3";
    let res = read_groups(&mut cur, &mut out, 0);
    assert_eq!(
        res,
        Groups {
            count: 0,
            ipv4_tail: false,
        }
    );
    assert_eq!(out, [0xCAFE; 8]);
    assert_eq!(cur, b"1:2:3");

    // Double colon stops after first group and preserves "::"
    let mut cur2: &[u8] = b"2001::1";
    let res2 = read_groups(&mut cur2, &mut out, 8);
    assert_eq!(
        res2,
        Groups {
            count: 1,
            ipv4_tail: false,
        }
    );
    assert_eq!(out[0], 0x2001);
    assert_eq!(&out[1..], &[0xCAFE; 7]);
    assert_eq!(cur2, b"::1");
}

#[test]
#[should_panic(expected = "own API precondition")]
fn capacity_above_eight_panics() {
    let mut out = [0u16; 8];
    let mut cur: &[u8] = b"1:2";
    let _ = read_groups(&mut cur, &mut out, 9);
}

#[test]
fn compressed_prefix_reserves_a_word_and_leaves_excess_input() {
    use node115_ipv6_groups::read_ipv6_prefix;

    let mut cursor = &b"1:2:3:4:5:6:7::9"[..];
    assert_eq!(
        read_ipv6_prefix(&mut cursor),
        Some([0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 7, 0, 0])
    );
    assert_eq!(cursor, b"9");

    let mut cursor = &b"AB10::192.0.2.128]"[..];
    assert_eq!(
        read_ipv6_prefix(&mut cursor),
        Some([0xab, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 128])
    );
    assert_eq!(cursor, b"]");
}

#[test]
fn failed_separator_or_early_ipv4_restores_entire_prefix() {
    for input in [b"1:Z".as_slice(), b"AB10:0.1.2.3::", b"1:2:"] {
        let mut cursor = input;
        assert_eq!(node115_ipv6_groups::read_ipv6_prefix(&mut cursor), None);
        assert!(std::ptr::eq(cursor, input));
    }
}
