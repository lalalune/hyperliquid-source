use node115_oracle_outcome_kind::OracleOutcomeKind;

#[test]
fn all_three_variants_round_trip_with_exact_tags_and_words() {
    let cases = [
        (OracleOutcomeKind::StandaloneOutcome, 0u8, "StandaloneOutcome"),
        (OracleOutcomeKind::Question, 1u8, "Question"),
        (OracleOutcomeKind::QuestionOutcome, 2u8, "QuestionOutcome"),
    ];
    for (kind, tag, name) in cases {
        assert_eq!(kind.tag(), tag);
        assert_eq!(kind.as_str(), name);
        assert_eq!(kind.tagged_result_word(), 0x09 | ((tag as u64) << 8));
        assert_eq!(OracleOutcomeKind::from_name(name), Ok(kind));
        assert_eq!(OracleOutcomeKind::from_bytes(name.as_bytes()), Ok(kind));
    }
}

#[test]
fn case_whitespace_nul_and_truncation_rejected() {
    for bad in [
        "",
        "question",
        "QUESTION",
        "Question ",
        " Question",
        "Question\0",
        "Standalone",
        "Outcome",
        "QuestionOutcome2",
        "StandaloneOutcome\n",
    ] {
        assert_eq!(OracleOutcomeKind::from_name(bad).unwrap_err().value(), bad);
        assert_eq!(
            OracleOutcomeKind::from_bytes(bad.as_bytes()).unwrap_err().value(),
            bad
        );
    }
}

#[test]
fn invalid_utf8_produces_lossy_replacement_error() {
    let err = OracleOutcomeKind::from_bytes(b"Question\xff").unwrap_err();
    assert_eq!(err.value(), "Question\u{fffd}");
    let err2 = OracleOutcomeKind::from_bytes(&[0xc0, 0xaf]).unwrap_err();
    assert_eq!(err2.value(), "\u{fffd}\u{fffd}");
}

#[test]
fn distinct_tagged_words_across_all_variants() {
    assert_eq!(OracleOutcomeKind::StandaloneOutcome.tagged_result_word(), 0x0009);
    assert_eq!(OracleOutcomeKind::Question.tagged_result_word(), 0x0109);
    assert_eq!(OracleOutcomeKind::QuestionOutcome.tagged_result_word(), 0x0209);
}
