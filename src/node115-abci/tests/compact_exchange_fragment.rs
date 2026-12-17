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
        (0x4240, 0),
        (0x4248, u64::MAX),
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
        assert_eq!(rows.len(), 13);
        assert_eq!(rows.remove(7).index, 26);
        assert_eq!(rows.remove(7).index, 27);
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

#[test]
fn pvs_hashes_only_the_two_words_and_preserves_empty_leaves() {
    let mut b = image(None);
    let leaves = |bytes: &[u8]| {
        let rows = compact_exchange_rows(bytes, 41).unwrap();
        let mut out = Vec::new();
        collect(&rows, "", &mut out);
        out
    };
    let base = leaves(&b);
    // Independent BLAKE3 vectors for eight zero bytes, eight ff bytes and empty input.
    let empty = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
    let pvs: Vec<_> = base
        .iter()
        .filter(|(path, _)| path.starts_with("27."))
        .map(|(path, hash)| (path.as_str(), hash.as_str()))
        .collect();
    assert_eq!(
        pvs,
        [
            (
                "27.0.0",
                "71e0a99173564931c0b8acc52d2685a8e39c64dc52e3d02390fdac2a12b155cb"
            ),
            ("27.0.1", empty),
            (
                "27.1.0",
                "73919af90e1fee9f2c6585e4534a6fa9e04931c0090b9c7ab9e631b16d8c8da0"
            ),
            ("27.1.1", empty),
        ]
    );

    for pos in 0x423f..=0x4250 {
        b[pos] ^= 1;
        let changed = leaves(&b);
        b[pos] ^= 1;
        let affected = match pos {
            0x423f => "25",
            0x4240..=0x4247 => "27.0.0",
            0x4248..=0x424f => "27.1.0",
            _ => "",
        };
        assert_eq!(base.len(), changed.len());
        for ((path, hash), (new_path, new_hash)) in base.iter().zip(&changed) {
            assert_eq!(path, new_path);
            assert_eq!(hash != new_hash, path == affected, "{pos:#x} at {path}");
        }
    }
}

#[path = "../../../research/work-items/RE-009-node115-compact-exchange-root-fragment/additional-row/row.rs"]
mod standalone;

#[test]
fn hlp_start_of_day_account_value_matches_standalone_projection() {
    // Same images as additional-row/replay.py, including noncanonical visitor inputs.
    let mut b = [0; 0x42c8];
    b[0x28..0x30].copy_from_slice(&41u64.to_le_bytes());
    let check = |image: &[u8; 0x42c8]| {
        let rows = compact_exchange_rows(image, 41).unwrap();
        assert_eq!(
            rows.iter().map(|row| row.index).collect::<Vec<_>>(),
            [12, 13, 15, 17, 23, 24, 25, 26, 27, 38, 46, 50, 55]
        );
        assert_eq!(rows[7], standalone::account_value_row(image));
    };
    let mixed = 0x1020304050607080;
    for (tag, amount) in [
        (0u64, u64::MAX),
        (1, 0),
        (1, mixed),
        (1, u64::MAX),
        (2, mixed),
        (0x100000001, mixed),
    ] {
        b[0x10f8..0x1100].copy_from_slice(&tag.to_le_bytes());
        b[0x1100..0x1108].copy_from_slice(&amount.to_le_bytes());
        check(&b);
    }
    for tag in [0u64, 1] {
        b[0x10f8..0x1100].copy_from_slice(&tag.to_le_bytes());
        b[0x1100..0x1108].copy_from_slice(&mixed.to_le_bytes());
        for pos in 0x10f8..0x1110 {
            for bit in 0..8 {
                b[pos] ^= 1 << bit;
                check(&b);
                b[pos] ^= 1 << bit;
            }
        }
    }
}
