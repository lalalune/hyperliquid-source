use node115_bole_entry_prefix::{prefix, Frontier, Inputs, LookupLane};

fn inp<'a>(
    primary: u64,
    primary_len: u64,
    indices: &'a [u64],
    occupied: &'a [u64],
    header: u64,
    map_len: u64,
) -> Inputs<'a> {
    Inputs {
        primary,
        primary_len,
        indices,
        occupied,
        header,
        map_len,
        auxiliary: 0x1234,
        float_bits: 0x3ff0_0000_0000_0000,
    }
}

#[test]
fn qualification_domain_limits_exact_boundary() {
    let idx32 = [0u64; 32];
    let idx33 = [0u64; 33];
    let occ16 = [1u64; 16];
    let occ17 = [1u64; 17];
    assert_eq!(prefix(inp(1, 16, &idx32, &occ16, 0, 0)), Some(Frontier::Returned2));
    assert_eq!(prefix(inp(1, 17, &idx32, &occ16, 0, 0)), None);
    assert_eq!(prefix(inp(1, 16, &idx33, &occ16, 0, 0)), None);
    assert_eq!(prefix(inp(1, 16, &idx32, &occ17, 0, 0)), None);
}

#[test]
fn primary_zero_returns_before_primary_len_or_index_guards() {
    assert_eq!(
        prefix(inp(0, 0, &[999], &[], 0, 0)),
        Some(Frontier::Returned2)
    );
}

#[test]
fn primary_guard_precedes_secondary_scan() {
    assert_eq!(
        prefix(inp(5, 5, &[999], &[], 0, 0)),
        Some(Frontier::PrimaryGuard {
            index: 5,
            length: 5,
        })
    );
    assert_eq!(
        prefix(inp(u64::MAX, 16, &[0], &[0], 0, 1)),
        Some(Frontier::PrimaryGuard {
            index: u64::MAX,
            length: 16,
        })
    );
}

#[test]
fn lane_selection_for_sentinel_and_non_sentinel_headers() {
    let occ = [0u64, 1];
    // Sentinel + map_len == 0 -> Returned2
    assert_eq!(
        prefix(inp(1, 2, &[0], &occ, 0x8000_0000_0000_0000, 0)),
        Some(Frontier::Returned2)
    );
    // Sentinel + map_len > 0 -> LookupLane::A
    assert_eq!(
        prefix(inp(1, 2, &[0], &occ, 0x8000_0000_0000_0000, 1)),
        Some(Frontier::Lookup {
            lane: LookupLane::A,
            primary: 1,
            secondary: 0,
            auxiliary: 0x1234,
            float_bits: 0x3ff0_0000_0000_0000,
        })
    );
    // Non-sentinel + map_len == 0 -> LookupLane::B
    assert_eq!(
        prefix(inp(1, 2, &[0], &occ, 0x8000_0000_0000_0001, 0)),
        Some(Frontier::Lookup {
            lane: LookupLane::B,
            primary: 1,
            secondary: 0,
            auxiliary: 0x1234,
            float_bits: 0x3ff0_0000_0000_0000,
        })
    );
}

#[test]
fn all_occupied_or_empty_indices_returns_returned2() {
    assert_eq!(
        prefix(inp(1, 2, &[], &[0], 0, 1)),
        Some(Frontier::Returned2)
    );
    assert_eq!(
        prefix(inp(1, 2, &[0, 1, 0], &[1, u64::MAX], 0, 1)),
        Some(Frontier::Returned2)
    );
}
