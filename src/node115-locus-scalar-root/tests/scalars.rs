use node115_abci::abci_hash::{ReductionNode, blake3_hash};
use node115_locus_scalar_root::{
    CHN_OFFSET, COMPACT_STATE_BYTES, ChainName, Error, HCM_OFFSET, HcmMode, LocusScalars,
    PDL_OFFSET, PMU_OFFSET,
};

const ORACLE: &str =
    include_str!("../../../research/work-items/RE-009-i11359-locus-scalar-root/oracle.tsv");

fn image(chn: u8, pdl: u8, hcm: u8, pmu: u64) -> Vec<u8> {
    let mut image = vec![0; COMPACT_STATE_BYTES];
    image[PMU_OFFSET..PMU_OFFSET + 8].copy_from_slice(&pmu.to_le_bytes());
    image[PDL_OFFSET] = pdl;
    image[HCM_OFFSET] = hcm;
    image[CHN_OFFSET] = chn;
    image
}

fn digest(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64);
    let mut out = [0; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
    }
    out
}

fn leaf(node: &ReductionNode) -> [u8; 32] {
    let ReductionNode::Leaf(digest) = node else {
        panic!("expected leaf, got {node:?}");
    };
    *digest
}

fn hcm_child(node: &ReductionNode) -> [u8; 32] {
    let ReductionNode::Nested(rows) = node else {
        panic!("hcm must be a branch, got {node:?}");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].index, 0);
    leaf(&rows[0].value)
}

#[test]
fn independent_oracle_covers_enum_width_and_qword_boundaries() {
    let mut cases = 0;
    for line in ORACLE.lines() {
        let fields: Vec<_> = line.split('\t').collect();
        assert_eq!(fields.len(), 9, "bad oracle row: {line}");
        let chn = fields[1].parse().unwrap();
        let pdl = fields[2].parse().unwrap();
        let hcm = fields[3].parse().unwrap();
        let pmu = u64::from_str_radix(fields[4], 16).unwrap();
        let scalars = LocusScalars::from_compact(&image(chn, pdl, hcm, pmu)).unwrap();
        let rows = scalars.root_rows();
        assert_eq!(
            rows.iter().map(|row| row.index).collect::<Vec<_>>(),
            [5, 6, 13, 14]
        );
        assert_eq!(leaf(&rows[0].value), digest(fields[5]), "{} chn", fields[0]);
        assert_eq!(leaf(&rows[1].value), digest(fields[6]), "{} pdl", fields[0]);
        assert_eq!(
            hcm_child(&rows[2].value),
            digest(fields[7]),
            "{} hcm",
            fields[0]
        );
        assert_eq!(leaf(&rows[3].value), digest(fields[8]), "{} pmu", fields[0]);
        cases += 1;
    }
    assert_eq!(cases, 13);
}

#[test]
fn all_native_enum_and_boolean_combinations_project() {
    let mut combinations = 0;
    for chn in 0..=3 {
        for hcm in 0..=2 {
            for pdl in 0..=1 {
                let scalars = LocusScalars::from_compact(&image(chn, pdl, hcm, u64::MAX)).unwrap();
                assert_eq!(scalars.chn.tag(), chn);
                assert_eq!(scalars.pdl, pdl == 1);
                assert_eq!(scalars.hcm.tag(), hcm);
                assert_eq!(scalars.pmu, u64::MAX);
                assert_eq!(scalars.root_rows().len(), 4);
                combinations += 1;
            }
        }
    }
    assert_eq!(combinations, 24);
}

#[test]
fn default_hcm_is_a_present_zero_word_child_and_narrow_flags_stay_narrow() {
    let scalars = LocusScalars::from_compact(&image(0, 0, 0, 0)).unwrap();
    assert_eq!(scalars.chn, ChainName::Local);
    assert_eq!(scalars.hcm, HcmMode::Disabled);
    let rows = scalars.root_rows();
    assert_eq!(hcm_child(&rows[2].value), blake3_hash(&0u64.to_le_bytes()));
    assert_eq!(leaf(&rows[0].value), blake3_hash(&[0]));
    assert_eq!(leaf(&rows[1].value), blake3_hash(&[0]));
    assert_ne!(leaf(&rows[0].value), blake3_hash(&0u64.to_le_bytes()));
    assert_ne!(leaf(&rows[1].value), blake3_hash(&0u64.to_le_bytes()));
}

#[test]
fn each_compact_scalar_changes_only_its_own_root_row() {
    let base = LocusScalars::from_compact(&image(0, 0, 0, 0))
        .unwrap()
        .root_rows();
    for (offset, value, changed) in [(CHN_OFFSET, 3, 0), (PDL_OFFSET, 1, 1), (HCM_OFFSET, 2, 2)] {
        let mut mutated = image(0, 0, 0, 0);
        mutated[offset] = value;
        let rows = LocusScalars::from_compact(&mutated).unwrap().root_rows();
        for index in 0..4 {
            if index == changed {
                assert_ne!(
                    rows[index], base[index],
                    "offset {offset:#x} did not change its row"
                );
            } else {
                assert_eq!(
                    rows[index], base[index],
                    "offset {offset:#x} changed sibling {index}"
                );
            }
        }
    }
    let rows = LocusScalars::from_compact(&image(0, 0, 0, u64::MAX))
        .unwrap()
        .root_rows();
    for index in 0..3 {
        assert_eq!(rows[index], base[index]);
    }
    assert_ne!(rows[3], base[3]);
}

#[test]
fn invalid_tags_fail_closed_at_each_enum_boundary() {
    for found in [2, 3, 4, u8::MAX] {
        assert_eq!(
            LocusScalars::from_compact(&image(0, found, 0, 0)),
            Err(Error::InvalidPdl(found))
        );
    }
    for found in [3, 4, u8::MAX] {
        assert_eq!(
            LocusScalars::from_compact(&image(0, 0, found, 0)),
            Err(Error::InvalidHcm(found))
        );
    }
    for found in [4, 5, u8::MAX] {
        assert_eq!(
            LocusScalars::from_compact(&image(found, 0, 0, 0)),
            Err(Error::InvalidChn(found))
        );
    }
}

#[test]
fn truncated_and_trailing_images_are_rejected_before_scalar_reads() {
    for actual in [
        0,
        1,
        PMU_OFFSET - 1,
        PMU_OFFSET,
        PDL_OFFSET - 1,
        PDL_OFFSET,
        HCM_OFFSET,
        CHN_OFFSET,
        COMPACT_STATE_BYTES - 1,
        COMPACT_STATE_BYTES + 1,
        COMPACT_STATE_BYTES + 64,
    ] {
        assert_eq!(
            LocusScalars::from_compact(&vec![0; actual]),
            Err(Error::WrongSize {
                expected: COMPACT_STATE_BYTES,
                actual,
            }),
            "length {actual:#x}"
        );
    }
}
