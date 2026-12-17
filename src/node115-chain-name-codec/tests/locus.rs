use node115_chain_name_codec::{locus::*, read_chain_field, ChainFieldRead};

#[test]
fn required_map_fields_precede_the_chain_store() {
    assert_eq!(
        map_chain_prefix([true; 5], None, false),
        Err("missing field `chn`")
    );
    assert_eq!(
        map_chain_prefix([false; 5], None, false),
        Err("missing field `ctx`")
    );
    let mut slot = None;
    let mut cursor = 5;
    let mut depth = Some(2);
    assert!(matches!(
        read_chain_field(
            "chn",
            br#""chn": {"Testnet":null}}"#,
            &mut cursor,
            &mut depth,
            &mut slot
        ),
        Some(ChainFieldRead::Value(_))
    ));
    assert_eq!(
        map_chain_prefix([true; 5], slot, false),
        Err("missing field `pdl`")
    );
    let mut result = [0xcc; 0xba0];
    store_chain(
        &mut result,
        map_chain_prefix([true; 5], slot, true).unwrap(),
    );
    assert_eq!(&result[0xb99..0xb9c], &[0xcc, 2, 0xcc]);
}

#[test]
fn sequence_close_depends_on_comma() {
    let mut at = 1;
    assert!(matches!(
        read_sequence_chain(b"x\n]", &mut at, &mut Some(1)),
        Some(SequenceChain::InvalidLength(_))
    ));
    assert_eq!(at, 2);
    assert_eq!(
        read_sequence_chain(b"xx,\n ]", &mut at, &mut Some(1)),
        Some(SequenceChain::Separator {
            code: 21,
            line: 2,
            column: 2
        })
    );
    assert_eq!(at, 5);
}

#[test]
fn unsupported_sequence_token_preserves_position() {
    let mut at = 0;
    let mut depth = Some(0);
    assert_eq!(read_sequence_chain(b" , {", &mut at, &mut depth), None);
    assert_eq!((at, depth), (0, Some(0)));
}

#[test]
fn outer_completion_is_atomic_on_depth_overflow_and_bad_offsets() {
    for (mut at, mut depth) in [(0, Some(255)), (2, Some(1))] {
        let initial = (at, depth);
        assert_eq!(
            finish_locus(
                Container::Map,
                b"}",
                &mut at,
                &mut depth,
                Ok(node115_chain_name_codec::ChainName::Local)
            ),
            None
        );
        assert_eq!((at, depth), initial);
    }
}

#[test]
fn failure_finishes_but_success_continues() {
    use node115_chain_name_codec::ChainName;
    let (mut at, mut depth) = (0, Some(2));
    assert_eq!(
        read_locus_chain(ChainSite::Sequence, b",\"Local\",", &mut at, &mut depth),
        Some(Ok(ChainName::Local))
    );
    assert_eq!((at, depth), (8, Some(2)));
    at = 0;
    let err = read_locus_chain(ChainSite::Sequence, b",\"local\",\n ]", &mut at, &mut depth)
        .unwrap()
        .unwrap_err();
    assert!(matches!(err.diagnostic, Diagnostic::Unknown(_)));
    assert_eq!((err.line, err.column, at, depth), (1, 8, 11, Some(3)));
}

#[test]
fn unsupported_exit_preserves_entry_state() {
    let (mut at, mut depth) = (0, Some(255));
    assert_eq!(
        read_locus_chain(ChainSite::Map(None), b":\"local\"}", &mut at, &mut depth),
        None
    );
    assert_eq!((at, depth), (0, Some(255)));
}

#[test]
fn map_scanner_retains_peek_error_after_closing_brace() {
    let (mut at, mut first, mut depth) = (1, true, Some(2));
    let input = b"{ \"chn\":\"Local\",\n }!";
    assert_eq!(
        next_map_key(input, &mut at, &mut first, &mut depth),
        Some(Ok(true))
    );
    assert_eq!((at, first, depth), (2, false, Some(2)));
    at += br#""chn""#.len(); // Resume after the decoded key.
    read_locus_chain(ChainSite::Map(None), input, &mut at, &mut depth)
        .unwrap()
        .unwrap();
    assert_eq!(
        next_map_key(input, &mut at, &mut first, &mut depth),
        Some(Err(LocusError {
            diagnostic: Diagnostic::Syntax(21),
            line: 2,
            column: 2
        }))
    );
    assert_eq!((&input[at..], depth), (&b"!"[..], Some(3)));
    let (mut at, mut first, mut depth) = (0, true, Some(255));
    assert_eq!(next_map_key(b" ?", &mut at, &mut first, &mut depth), None);
    assert_eq!((at, first, depth), (0, true, Some(255)));
}

#[test]
fn map_chain_resumes_at_sibling_and_checks_missing_fields_after_close() {
    let mut map = MapProgress {
        first: true,
        preceding: [true; 5],
        chain: None,
        pdl: false,
    };
    let (mut at, mut depth) = (1, Some(3));
    let data = br#"{"c\u0068n":{"Local":null},"pdl":0}"#;
    assert_eq!(
        map.resume(data, &mut at, &mut depth),
        Some(Ok(MapHandoff::Field(6)))
    );
    assert_eq!(&data[at..], b":0}");
    at += 2;
    map.pdl = true;
    assert_eq!(
        map.resume(data, &mut at, &mut depth),
        Some(Ok(MapHandoff::Prefix(map.chain.unwrap())))
    );
    assert_eq!((&data[at..], depth), (&b"}"[..], Some(3)));
    let mut map = MapProgress {
        first: true,
        chain: None,
        ..map
    };
    let mut at = 1;
    assert_eq!(
        map.resume(b"{\n }!", &mut at, &mut depth),
        Some(Err(LocusError {
            diagnostic: Diagnostic::Message("missing field `chn`"),
            line: 2,
            column: 2
        }))
    );
    assert_eq!((at, depth), (4, Some(4)));
}

#[test]
fn unsupported_second_key_rolls_back_first_chain() {
    let initial = MapProgress {
        first: true,
        preceding: [false; 5],
        chain: None,
        pdl: false,
    };
    let mut map = initial;
    let (mut at, mut depth) = (1, Some(2));
    assert_eq!(
        map.resume(b"{\"chn\":\"Local\",\"\xff\"", &mut at, &mut depth),
        None
    );
    assert_eq!((map, at, depth), (initial, 1, Some(2)));
}

#[test]
fn map_tail_checks_wait_for_end_and_restore_depth_once() {
    let input = br#"{"chn":"Local","msc":0}"#;
    let mut state = MapProgress {
        first: true,
        preceding: [true; 5],
        chain: None,
        pdl: true,
    };
    let (mut at, mut depth) = (1, Some(8));
    assert_eq!(
        state.resume_checked([false; 7], input, &mut at, &mut depth),
        Some(Ok(MapStep::Field(15)))
    );
    assert_eq!((&input[at..], depth), (&b":0}"[..], Some(8)));
    at += 2;
    let end = at;
    let mut overflow = Some(255);
    assert_eq!(
        state.resume_checked([true; 7], input, &mut at, &mut overflow),
        None
    );
    assert_eq!((at, overflow), (end, Some(255)));
    assert_eq!(
        state
            .resume_checked([false; 7], input, &mut at, &mut depth)
            .unwrap()
            .unwrap_err()
            .diagnostic,
        Diagnostic::Message("missing field `blp`")
    );
    assert_eq!((at, depth), (input.len(), Some(9)));
}

#[test]
fn map_record_projection_preserves_unresolved_tail() {
    let mut record = [0xad; 0xba0];
    MapStep::Field(7).project_record(&mut record, None, None);
    assert_eq!(record, [0xad; 0xba0]);
    let complete = MapStep::Complete(node115_chain_name_codec::ChainName::Testnet);
    complete.project_record(&mut record, None, None);
    assert_eq!(record[0xb9a], 2);
    assert_eq!(&record[0xa58..0xa60], &0x3fd999999999999au64.to_le_bytes());
    assert_eq!(&record[0xa72..0xa78], &[0, 0xad, 0xad, 0xad, 0xad, 0xad]);
    complete.project_record(&mut record, Some(&[9; 32]), Some(&[7; 64]));
    assert_eq!(&record[0x9f8..0xa18], &[9; 32]);
    assert_eq!(&record[0xa38..0xa78], &[7; 64]);
}

#[test]
fn chain_and_required_pdl_share_the_sequence() {
    use node115_chain_name_codec::ChainName;
    let (mut at, mut depth) = (0, Some(3));
    assert_eq!(
        read_sequence_chain_pdl(br#","Local",false]"#, &mut at, &mut depth),
        Some(Ok((ChainName::Local, false)))
    );
    assert_eq!((at, depth), (14, Some(3)));
    at = 0;
    assert_eq!(
        read_sequence_chain_pdl(br#","Local",42]"#, &mut at, &mut depth),
        None
    );
    assert_eq!((at, depth), (0, Some(3)));
    let err = read_sequence_chain_pdl(br#","Local"]"#, &mut at, &mut depth)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        err.diagnostic,
        Diagnostic::Message("invalid length 6, expected struct Locus with 16 elements")
    );
    assert_eq!((at, depth), (9, Some(4)));
}

#[test]
fn absent_ua_r_reaches_the_next_required_element() {
    let (mut at, mut depth) = (0, Some(1));
    let data = br#","Mainnet",true ]"#;
    let err = read_sequence_slots(
        data,
        &mut at,
        &mut depth,
        |_, _, _| panic!(),
        |_, _, _| panic!(),
        |_, _, _| panic!(),
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(
        err.diagnostic,
        Diagnostic::Message("invalid length 8, expected struct Locus with 16 elements")
    );
    assert_eq!((at, depth), (data.len(), Some(2)));
}
