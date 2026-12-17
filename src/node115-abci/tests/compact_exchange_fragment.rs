use node115_abci::abci_hash::{
    ReductionNode, ReductionRow, blake3_hash,
    compact_exchange::{FragmentError, compact_exchange_rows},
};

fn image(freeze: Option<u64>) -> Vec<u8> {
    let mut b = vec![0xcc; 0x42c8];
    for (offset, value) in [
        (0x28, 41u64),
        (0x4220, (-0.0f64).to_bits()),
        (0x4228, 0x1020304050607080),
        (0x4230, u64::MAX),
        (0x4238, 0.125f64.to_bits()),
        (0x4270, 37),
        (0x10f0, freeze.unwrap_or(u64::MAX)),
    ] {
        b[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    set_clock(&mut b, 1970, 1, 0, 0);
    b[0x10e8..0x10ec].copy_from_slice(&u32::from(freeze.is_some()).to_le_bytes());
    b[0x42ac..0x42b0].copy_from_slice(&[0, 1, 1, 0]);
    b
}
fn collect(rows: &[ReductionRow], prefix: &str, out: &mut Vec<(String, String)>) {
    for row in rows {
        let path = format!("{prefix}{}", row.index);
        match &row.value {
            ReductionNode::Nested(children) => collect(children, &format!("{path}."), out),
            ReductionNode::Leaf(digest) => {
                out.push((path, digest.iter().map(|b| format!("{b:02x}")).collect()))
            }
        }
    }
}
#[test]
fn ten_slots_match_independent_reference_digests() {
    for freeze in [None, Some(0), Some(0xfedcba9876543210)] {
        let key = freeze.map_or_else(|| "None".to_owned(), |v| v.to_string());
        let mut actual = Vec::new();
        let mut rows = compact_exchange_rows(&image(freeze), 41).unwrap();
        assert_eq!(rows.len(), 11);
        assert_eq!(
            rows.remove(2),
            ReductionRow {
                index: 15,
                value: ReductionNode::Leaf(blake3_hash(&[0; 12])),
            }
        );
        collect(&rows, "", &mut actual);
        let expected:Vec<_>=include_str!("../../../research/work-items/RE-009-node115-compact-exchange-root-fragment/reference.tsv")
            .lines().map(|s|s.split_ascii_whitespace().collect::<Vec<_>>()).filter(|r|r[0]==key)
            .map(|r|(r[1].to_owned(),r[3].to_owned())).collect();
        assert_eq!(actual, expected);
    }
}
#[test]
fn rejects_wrong_height_bad_tag_invalid_flag_and_nonfinite_limit() {
    let mut b = image(None);
    assert!(matches!(
        compact_exchange_rows(&b, 42),
        Err(FragmentError::Restore(_))
    ));
    assert!(matches!(
        compact_exchange_rows(&b[1..], 41),
        Err(FragmentError::Restore(_))
    ));
    b[0x10e8] = 2;
    assert!(matches!(
        compact_exchange_rows(&b, 41),
        Err(FragmentError::Restore(_))
    ));
    b[0x10e8] = 0;
    b[0x42ad] = 4;
    assert_eq!(
        compact_exchange_rows(&b, 41),
        Err(FragmentError::InvalidFlag { slot: 38, value: 4 })
    );
    b[0x42ad] = 0;
    b[0x4238..0x4240].copy_from_slice(&f64::INFINITY.to_le_bytes());
    assert_eq!(
        compact_exchange_rows(&b, 41),
        Err(FragmentError::NonFiniteLimit { slot: 25 })
    );
}

fn set_clock(b: &mut [u8], year: i32, ordinal: i32, seconds: u32, nanos: u32) {
    let packed = (year << 13) | (ordinal << 4);
    b[0x4288..0x428c].copy_from_slice(&packed.to_le_bytes());
    b[0x428c..0x4290].copy_from_slice(&seconds.to_le_bytes());
    b[0x4290..0x4294].copy_from_slice(&nanos.to_le_bytes());
}

#[test]
fn last_hlp_cancel_time_uses_signed_epoch_and_raw_fraction() {
    // #115 visitor 0x141b1e0. Extreme words probe arithmetic only.
    for (year, ordinal, seconds, nanos, epoch) in [
        (1969, 365, 86399, 999999999, -1i64),
        (2000, 60, 7, 123456789, 951782407),
        (0, 1, 0, 1, -62167219200),
        (-399, 1, 0, 7, -74758377600),
        (-262144, 0, 0, 0, -8334632937600),
        (262143, 511, u32::MAX, u32::MAX, 8214605908095),
    ] {
        let mut b = image(None);
        set_clock(&mut b, year, ordinal, seconds, nanos);
        let mut bytes = [0; 12];
        bytes[..8].copy_from_slice(&epoch.to_le_bytes());
        bytes[8..].copy_from_slice(&nanos.to_le_bytes());
        let rows = compact_exchange_rows(&b, 41).unwrap();
        assert_eq!(rows[2].index, 15);
        assert_eq!(rows[2].value, ReductionNode::Leaf(blake3_hash(&bytes)));
        b[0x4288] ^= 15;
        b[0x4294] ^= 1;
        assert_eq!(compact_exchange_rows(&b, 41).unwrap(), rows);
        b[0x4290] ^= 1;
        assert_ne!(compact_exchange_rows(&b, 41).unwrap()[2], rows[2]);
    }
}
