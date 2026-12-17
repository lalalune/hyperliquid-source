use node115_action_enum_variant_matchers::{
    ActionVariantSet, PERP_WIRE_NAMES, SHORT114_WIRE_NAMES, TAG18_WIRE_NAMES,
};

#[test]
fn perp_alias_pair_and_strict_byte_boundaries() {
    assert_eq!(ActionVariantSet::Perp.from_bytes(b"setDeployerFees"), Some(9));
    assert_eq!(ActionVariantSet::Perp.from_bytes(b"setFeeScale"), Some(9));
    assert_eq!(ActionVariantSet::Perp.from_bytes(b"hip3Star"), Some(15));
    assert_eq!(PERP_WIRE_NAMES.len(), 17);

    // Case mutations, trailing NUL, whitespace, prefixes/suffixes must all fail.
    for bad in [
        b"" as &[u8],
        b"RegisterAsset",
        b"registerAsset ",
        b" registerAsset",
        b"registerAsset\0",
        b"setFeeScale2",
        b"hip3star",
        b"\xffregisterAsset",
    ] {
        assert_eq!(ActionVariantSet::Perp.from_bytes(bad), None, "{bad:?}");
    }
}

#[test]
fn short114_exact_bijection_and_observed_alphabet_gaps() {
    assert_eq!(SHORT114_WIRE_NAMES.len(), 114);
    for (idx, name) in SHORT114_WIRE_NAMES.iter().enumerate() {
        assert_eq!(
            ActionVariantSet::Short114.from_bytes(name.as_bytes()),
            Some(idx as u8),
            "name={name}"
        );
    }
    // Deliberate gaps in the #115 Short114 alphabet must return None.
    for absent in [
        "i", "U", "V", "ll", "GG", "MM", "NN", "SS", "ddd", "eee", "uuu", "AAA", "ab", "ba", "",
    ] {
        assert_eq!(
            ActionVariantSet::Short114.from_bytes(absent.as_bytes()),
            None,
            "absent={absent}"
        );
    }
}

#[test]
fn tag18_exact_mapping_and_case_sensitivity() {
    assert_eq!(TAG18_WIRE_NAMES.len(), 18);
    for (idx, name) in TAG18_WIRE_NAMES.iter().enumerate() {
        assert_eq!(
            ActionVariantSet::Tag18.from_bytes(name.as_bytes()),
            Some(idx as u8),
            "name={name}"
        );
    }
    for bad in ["p", "ps", "PS", "E", "BTP", "ADL", "ri\0", "mbs "] {
        assert_eq!(
            ActionVariantSet::Tag18.from_bytes(bad.as_bytes()),
            None,
            "bad={bad:?}"
        );
    }
}

#[test]
fn visit_word_encodes_tag_in_high_byte_and_0x09_in_low_byte() {
    for tag in 0u8..=u8::MAX {
        let word = ActionVariantSet::visit_word(tag);
        assert_eq!(word & 0xff, 0x09);
        assert_eq!((word >> 8) as u8, tag);
    }
}

#[test]
fn non_utf8_and_cross_set_isolation() {
    let bad_utf8: &[&[u8]] = &[&[0x80], &[0xff, 0xfe], b"a\x80", b"e\xff"];
    for set in [
        ActionVariantSet::Perp,
        ActionVariantSet::Short114,
        ActionVariantSet::Tag18,
    ] {
        for bytes in bad_utf8 {
            assert_eq!(set.from_bytes(bytes), None);
        }
    }
    assert_eq!(ActionVariantSet::Perp.from_bytes(b"a"), None);
    assert_eq!(ActionVariantSet::Short114.from_bytes(b"registerAsset"), None);
    assert_eq!(ActionVariantSet::Tag18.from_bytes(b"aa"), None);
}
