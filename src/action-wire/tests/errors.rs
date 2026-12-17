use action_wire::error_display::*;

#[test]
fn all_arms_and_template_bytes() {
    let mut count = 0;
    let mut args = 0;
    let mut templates =
        include_str!("../../../research/work-items/RE-005-node115-action-signing/templates.tsv")
            .lines()
            .skip(1);
    for line in include_str!("../../../research/work-items/action-wire-error-display-115/arms.tsv")
        .lines()
        .skip(1)
    {
        let row: Vec<_> = line.split('\t').collect();
        let tag = row[0].parse().unwrap();
        assert_eq!(tag, count);
        count += 1;
        let arity = row[3].parse::<usize>().unwrap();
        assert_eq!(known_wire_error_text(tag), Some(row[7]));
        let mut seen = Vec::new();
        let rendered = render_error(tag, |arg| {
            seen.push(arg);
            Some(format!("[{}]", seen.len()))
        })
        .unwrap();
        assert_eq!(arguments(tag).unwrap(), seen);
        assert_eq!(seen.len(), arity);
        args += arity;
        if arity == 0 {
            assert_eq!(render_record(&tag.to_le_bytes()).unwrap(), row[7]);
        } else {
            let (id, hex) = templates.next().unwrap().split_once('\t').unwrap();
            assert_eq!(id, row[0]);
            let template: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            assert_eq!(template.len(), row[6].parse::<usize>().unwrap());
            assert_eq!(
                rendered,
                render_template(&template, &["[1]", "[2]", "[3]"][..arity]).unwrap()
            );
            assert_eq!(
                decode_template(&template[..template.len() - 1]),
                Err(TemplateDecodeError::MissingTerminator)
            );
        }
    }
    assert!(templates.next().is_none());
    assert_eq!((count, args), (418, 97));
    assert_eq!(arguments(ACTION_SUCCESS_TAG), None);
    assert_eq!(known_wire_error_text(u16::MAX), None);
    assert_eq!(render_record(&[1]), None);
    assert_eq!(
        render_template(&[0xc0, 0], &[]),
        Err(TemplateDecodeError::ArgumentCount {
            expected: 1,
            actual: 0
        })
    );
    assert_eq!(
        decode_template(&[0x80, 1]),
        Err(TemplateDecodeError::TruncatedLongLength)
    );
    assert_eq!(
        decode_template(&[2, 1]),
        Err(TemplateDecodeError::TruncatedLiteral {
            expected: 2,
            available: 1
        })
    );
}

#[test]
fn scalar_and_unresolved_records() {
    let mut record = [0; 24];
    record[0..2].copy_from_slice(&TAG_NONCE_TOO_HIGH.to_le_bytes());
    record[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    record[16..24].copy_from_slice(&2u64.to_le_bytes());
    assert_eq!(
        render_record(&record).unwrap(),
        "Invalid nonce: nonce too high 18446744073709551615 > 2"
    );
    assert_eq!(render_record(&record[..23]), None);
    assert_eq!(
        render_record(&TAG_MANUAL_UNJAIL_COOLDOWN.to_le_bytes()).unwrap(),
        "Can only manually unjail once every 300 seconds"
    );
    assert_eq!(
        render_record(&[120, 0, 0]).unwrap(),
        "Only post-only orders allowed immediately after network upgrade"
    );
    assert_eq!(
        render_record(&[121, 0, 1]).unwrap(),
        "Withdrawals disabled during extreme L1 congestion"
    );
    assert_eq!(render_record(&[0; 21]), None);
    assert_eq!(
        render_record(&[0; 22]).unwrap(),
        "Duplicate vault address 0x0000000000000000000000000000000000000000"
    );
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn default_display_through_both_writer_callbacks() {
    let mut tags = [false; 418];
    let mut count = 0;
    let mut lookups = 0;
    for row in include_str!(
        "../../../research/work-items/RE-005-node115-action-error-arguments/rendered.tsv"
    )
    .lines()
    .skip(1)
    {
        let (record, expected) = row.split_once('\t').unwrap();
        let record = unhex(record);
        let tag = u16::from_le_bytes([record[0], record[1]]);
        let text = render_record_with(&record, |address, len| {
            assert_eq!(address, 0x600000100);
            let data = "Asset-Δ".as_bytes();
            assert_eq!(len, data.len());
            lookups += 1;
            Some(data)
        });
        assert_eq!(
            text,
            Some(String::from_utf8(unhex(expected)).unwrap()),
            "tag {tag}, case {count}"
        );
        tags[tag as usize] = true;
        count += 1;
    }
    assert_eq!(count, 550);
    assert_eq!(lookups, 20);
    assert!(tags.into_iter().all(|x| x));
}

#[test]
fn indirect_fields_and_invalid_nested_discriminants_are_bounded() {
    let mut bytes = [0; 32];
    bytes[0] = 62;
    bytes[8..16].copy_from_slice(&4u64.to_le_bytes());
    bytes[16..24].copy_from_slice(&0x100u64.to_le_bytes());
    bytes[24..].copy_from_slice(&4u64.to_le_bytes());
    assert_eq!(render_record(&bytes), None);
    assert_eq!(render_record_with(&bytes, |_, _| Some(b"abc")), None);
    assert_eq!(render_record_with(&bytes, |_, _| Some(b"abc\xff")), None);
    assert_eq!(render_record_with(&bytes[..31], |_, _| panic!()), None);
    bytes[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(render_record_with(&bytes, |_, _| panic!()), None);
    for (tag, off, value) in [(57u16, 2, 6), (241, 2, 13), (403, 2, 10), (352, 16, 3)] {
        let mut bad = [0; 32];
        bad[0..2].copy_from_slice(&tag.to_le_bytes());
        bad[off] = value;
        assert_eq!(render_record(&bad), None);
    }
}

#[test]
fn ethereum_message_selectors_match_the_native_writer() {
    let mut cases = 0;
    let mut tags = [false; 37];
    let mut external = 0;
    for row in
        include_str!("../../../research/work-items/RE-005-node115-action-eth-display/cases.tsv")
            .lines()
            .skip(1)
    {
        let (record, expected) = row.split_once('\t').unwrap();
        let record = unhex(record);
        tags[record[16] as usize] = true;
        let result = render_record_with_display(
            &record,
            |ptr, n| {
                assert_eq!(ptr, 0x600000100);
                let data = "Asset-Δ".as_bytes();
                assert_eq!(n, data.len());
                Some(data)
            },
            |object, table| {
                assert_eq!(object, 0x7feffc068);
                assert_eq!(table, 0x7feffc040);
                external += 1;
                assert!(render_record(&record).is_none());
                Some("42".into())
            },
        );
        assert_eq!(
            result,
            Some(String::from_utf8(unhex(expected)).unwrap()),
            "case {cases}"
        );
        cases += 1;
    }
    assert_eq!(cases, 231);
    assert_eq!(external, 4);
    assert!(tags.into_iter().all(|v| v));
}

#[test]
fn ethereum_invalid_nested_data_is_bounded() {
    let mut record = [0; 112];
    record[..2].copy_from_slice(&352u16.to_le_bytes());
    for (arm, offset, invalid) in [
        (3, 16, 49u64),
        (3, 16, 52),
        (5, 8, 2),
        (15, 16, 38),
        (16, 8, 11),
        (18, 1, 5),
        (26, 16, 1_000_000_000),
        (31, 8, 2),
        (32, 48, 1_000_000_000),
        (37, 1, 0),
    ] {
        record[16..].fill(0);
        record[16] = arm;
        record[16 + offset..24 + offset].copy_from_slice(&invalid.to_le_bytes());
        assert_eq!(render_record(&record), None, "arm {arm}");
    }
    for (arm, end) in [(17, 21), (10, 24), (32, 52), (26, 20), (5, 48 + 34)] {
        record[16..].fill(0);
        record[16] = arm;
        assert_eq!(render_record(&record[..16 + end - 1]), None);
        assert!(render_record(&record[..16 + end]).is_some());
    }
}

#[test]
fn ethereum_reverts_use_bounded_abi_words_and_utf8_fallback() {
    let mut count = 0;
    for line in
        include_str!("../../../research/work-items/RE-005-node115-action-eth-display/reverts.tsv")
            .lines()
            .skip(1)
    {
        let mut fields = line.split('\t');
        let record = unhex(fields.next().unwrap());
        let data = unhex(fields.next().unwrap());
        let output = unhex(fields.next().unwrap());
        let rendered = render_record_with(&record, |address, len| {
            assert_eq!(address, 0x600000100);
            assert_eq!(len, data.len());
            Some(&data)
        });
        assert_eq!(
            rendered.as_deref().map(str::as_bytes),
            Some(output.as_slice()),
            "revert {count}"
        );
        if !data.is_empty() {
            assert_eq!(render_record(&record), None);
        }
        count += 1;
    }
    assert_eq!(count, 36);
}

#[test]
fn typed_display_argument_sources_follow_the_native_writer() {
    use ArgumentSource::*;

    let mut expected = include_str!(
        "../../../research/work-items/action-wire-error-display-115/template-args.tsv"
    )
    .lines()
    .skip(1);
    let mut counts = [0; 4];
    for tag in 0..ACTION_SUCCESS_TAG {
        for (index, arg) in arguments(tag).unwrap().iter().enumerate() {
            let fields: Vec<_> = expected.next().unwrap().split('\t').collect();
            assert_eq!(fields[0], tag.to_string());
            assert_eq!(fields[1], index.to_string());
            assert_eq!(fields[2], format!("{:#x}", arg.formatter_va));
            let (kind, source) = match arg.source {
                PayloadRef(at) => (0, ("sp", at.to_string())),
                PayloadWord(at) => (1, ("sc", at.to_string())),
                Immediate(bits) => (2, ("si", format!("{bits:#x}"))),
                StaticWord(bits) => {
                    let address = match bits {
                        0x4059000000000000 => 4560024, // 100.0
                        0x4014000000000000 => 4559824, // 5.0
                        0x4024000000000000 => 4559848, // 10.0
                        3 => 4561192,
                        10 => 4560832,
                        50 => 4561960,
                        1000 => 4561920,
                        _ => panic!("unexpected static word {bits:#x}"),
                    };
                    (3, ("va", address.to_string()))
                }
            };
            assert_eq!(fields[3], source.0);
            assert_eq!(fields[4], source.1);
            counts[kind] += 1;
        }
    }
    assert!(expected.next().is_none());
    assert_eq!(counts, [79, 5, 4, 9]);
}
