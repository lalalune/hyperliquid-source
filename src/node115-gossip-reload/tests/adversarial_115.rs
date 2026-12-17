//! Adversarial and #115 boundary tests for `node115-gossip-reload`.
use node115_gossip_reload::metadata_gate_opens;

#[test]
fn signed_first_dword_wrap_boundary() {
    // 0x7fff_ffff (+i32::MAX) > 0x8000_0000 (i32::MIN) under signed first-dword semantics
    assert!(metadata_gate_opens([0x7fff_ffff, 0, 0], [0x8000_0000, u32::MAX, u32::MAX]));
    assert!(!metadata_gate_opens([0x8000_0000, u32::MAX, u32::MAX], [0x7fff_ffff, 0, 0]));
    // 0 > -1 (0xffff_ffff)
    assert!(metadata_gate_opens([0, 0, 0], [u32::MAX, u32::MAX, u32::MAX]));
    assert!(!metadata_gate_opens([u32::MAX, u32::MAX, u32::MAX], [0, 0, 0]));
    // -1 (0xffff_ffff) > i32::MIN (0x8000_0000)
    assert!(metadata_gate_opens([u32::MAX, 0, 0], [0x8000_0000, u32::MAX, u32::MAX]));
}

#[test]
fn unsigned_secondary_and_tertiary_tiebreaks() {
    // Second and third dwords compare unsigned (0x8000_0000 > 0x7fff_ffff)
    assert!(metadata_gate_opens([5, 0x8000_0000, 0], [5, 0x7fff_ffff, u32::MAX]));
    assert!(!metadata_gate_opens([5, 0x7fff_ffff, u32::MAX], [5, 0x8000_0000, 0]));
    assert!(metadata_gate_opens([5, 9, 0x8000_0000], [5, 9, 0x7fff_ffff]));
    assert!(!metadata_gate_opens([5, 9, 0x7fff_ffff], [5, 9, 0x8000_0000]));
}

#[test]
fn strict_order_irreflexive_and_antisymmetric() {
    let samples = [
        [0x8000_0000, 0, 0],
        [u32::MAX, u32::MAX, u32::MAX],
        [0, 0, 0],
        [0, 0, 1],
        [0, 1, 0],
        [0x7fff_ffff, u32::MAX, u32::MAX],
    ];
    for (i, &a) in samples.iter().enumerate() {
        assert!(!metadata_gate_opens(a, a), "equal triple must not open gate");
        for (j, &b) in samples.iter().enumerate() {
            if i < j {
                assert!(metadata_gate_opens(b, a));
                assert!(!metadata_gate_opens(a, b));
            }
        }
    }
}
