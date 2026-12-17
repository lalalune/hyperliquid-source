use node115_evm_precompile_outcome_names::ReadPrecompileOutcomeName;

#[test]
fn all_four_variants_match_tags_names_and_tagged_result_words() {
    let expected = [
        (0u8, 0x0009u64, ReadPrecompileOutcomeName::Ok, "Ok"),
        (1, 0x0109, ReadPrecompileOutcomeName::OutOfGas, "OutOfGas"),
        (2, 0x0209, ReadPrecompileOutcomeName::Error, "Error"),
        (
            3,
            0x0309,
            ReadPrecompileOutcomeName::UnexpectedError,
            "UnexpectedError",
        ),
    ];

    assert_eq!(ReadPrecompileOutcomeName::ALL.len(), expected.len());
    for (idx, (tag, word, variant, name)) in expected.into_iter().enumerate() {
        assert_eq!(ReadPrecompileOutcomeName::ALL[idx], variant);
        assert_eq!(variant.tag(), tag);
        assert_eq!(variant.name(), name);
        assert_eq!(variant.tagged_result_word(), word);
        assert_eq!(ReadPrecompileOutcomeName::from_name(name), Some(variant));
    }
}

#[test]
fn rejects_case_whitespace_nul_and_prefix_truncations() {
    assert_eq!(ReadPrecompileOutcomeName::from_name(""), None);
    for variant in ReadPrecompileOutcomeName::ALL {
        let name = variant.name();
        assert_eq!(
            ReadPrecompileOutcomeName::from_name(&name.to_ascii_lowercase()),
            None
        );
        assert_eq!(
            ReadPrecompileOutcomeName::from_name(&name.to_ascii_uppercase()),
            None
        );
        for len in 0..name.len() {
            assert_eq!(ReadPrecompileOutcomeName::from_name(&name[..len]), None);
        }
        assert_eq!(
            ReadPrecompileOutcomeName::from_name(&format!("{name}\0")),
            None
        );
        assert_eq!(
            ReadPrecompileOutcomeName::from_name(&format!(" {name}")),
            None
        );
        assert_eq!(
            ReadPrecompileOutcomeName::from_name(&format!("{name} ")),
            None
        );
    }
}

#[test]
fn rejects_near_miss_outcome_spellings() {
    for bad in [
        "OK",
        "ok",
        "Err",
        "Revert",
        "Out_Of_Gas",
        "OutOfGasError",
        "Unexpected",
        "Unexpected_Error",
        "Timeout",
    ] {
        assert_eq!(ReadPrecompileOutcomeName::from_name(bad), None);
    }
}
