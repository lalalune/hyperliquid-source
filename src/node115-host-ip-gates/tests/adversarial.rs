#[path = "../collection.rs"]
mod collection;

use node115_host_ip_gates::{admission, read_ipv4, should_probe, Admission};

#[test]
fn admission_length_parity_and_remaining_boundaries() {
    assert_eq!(admission(16, 1, 0), Admission::BeforeParser);
    assert_eq!(admission(u64::MAX, 0xff, 0), Admission::BeforeParser);

    assert_eq!(admission(15, 1, 0), Admission::Collect);
    assert_eq!(admission(15, 0xff, 0), Admission::Collect);
    assert_eq!(admission(15, 0xfe, 0), Admission::Reject);
    assert_eq!(admission(15, 0, 0), Admission::Reject);
    assert_eq!(admission(15, 1, 1), Admission::Reject);
    assert_eq!(admission(0, 1, 0), Admission::Collect);
}

#[test]
fn should_probe_exact_msb_sentinel() {
    assert!(should_probe(1u64 << 63));
    for v in [0, 1, (1u64 << 63) - 1, (1u64 << 63) + 1, u64::MAX] {
        assert!(!should_probe(v), "unexpected probe true for {v:#x}");
    }
}

#[test]
fn read_ipv4_prefix_consumption_and_error_cursor_preservation() {
    let valid_cases: &[(&[u8], [u8; 4], &[u8])] = &[
        (b"0.0.0.0", [0, 0, 0, 0], b""),
        (b"255.255.255.255", [255, 255, 255, 255], b""),
        (b"127.0.0.1:8080", [127, 0, 0, 1], b":8080"),
        (b"10.20.30.40.50", [10, 20, 30, 40], b".50"),
    ];
    for &(input, want, rem) in valid_cases {
        let mut cur = input;
        assert_eq!(read_ipv4(&mut cur), Some(want));
        assert_eq!(cur, rem);
    }

    let invalid_cases: &[&[u8]] = &[
        b"",
        b"256.0.0.1",
        b"1.2.3.256",
        b"01.2.3.4",
        b"1.02.3.4",
        b"1.2.3.00",
        b"1000.0.0.1",
        b"1.2.3.4000",
        b"1.2.3",
        b"1.2.3.",
        b".1.2.3",
        b"+1.2.3.4",
        b" 1.2.3.4",
        b"1..2.3",
    ];
    for &bad in invalid_cases {
        let mut cur = bad;
        assert_eq!(read_ipv4(&mut cur), None, "expected None for {:?}", bad);
        assert_eq!(cur, bad, "cursor mutated on error for {:?}", bad);
    }
}

#[test]
fn collection_uses_text_order_and_stops_at_internal_matches() {
    use collection::{collection_step, CollectionStep::*};
    let keys: &[&[u8]] = &[b"10.0.0.1", b"10.0.0.10", b"2.0.0.1"];
    assert_eq!(collection_step(b"10.0.0.10", keys, 2), Match(1));
    assert_eq!(collection_step(b"10.0.0.2", keys, 0), LeafGap(2));
    assert_eq!(
        collection_step(b"10.0.0.2", keys, 2),
        Descend { edge: 2, height: 1 }
    );
    assert_eq!(collection_step(b"9.0.0.1", keys, 0), LeafGap(3));
    assert_eq!(collection_step(b"9.0.0.1", &[], 0), LeafGap(0));
}
