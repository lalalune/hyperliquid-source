use node115_chain_name_codec::ChainName;

const VISITORS: &str =
    include_str!("../../../research/work-items/RE-015-chain-codec-115/visitor-cases.tsv");
const SERIALIZERS: &str =
    include_str!("../../../research/work-items/RE-015-chain-codec-115/serializer-cases.tsv");
const TAGGED_VISITORS: [bool; 5] = [true, true, true, false, false];

fn parse_hex(input: &str) -> Vec<u8> {
    if input == "-" {
        return Vec::new();
    }
    input
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digits = core::str::from_utf8(pair).unwrap();
            u8::from_str_radix(digits, 16).unwrap()
        })
        .collect()
}

#[test]
fn all_target_visitor_rows_match_exact_name_rules() {
    let mut rows = 0usize;
    for line in VISITORS.lines().skip(1) {
        let cols: Vec<_> = line.split('\t').collect();
        assert_eq!(cols.len(), 9, "malformed fixture row: {line}");
        let bytes = parse_hex(cols[0]);
        let chain = ChainName::from_bytes(&bytes);
        assert_eq!(cols[7], chain.map_or("-", ChainName::name));

        for (i, tagged) in TAGGED_VISITORS.iter().copied().enumerate() {
            if let Some(chain) = chain {
                let expected = if tagged {
                    format!("ok:{:#x}", chain.tagged_result_word())
                } else {
                    format!("ok:{:#x}", chain.tag())
                };
                assert_eq!(cols[2 + i], expected, "visitor {i}, input {}", cols[0]);
            } else {
                assert!(
                    cols[2 + i].starts_with("err:"),
                    "visitor accepted {}",
                    cols[0]
                );
            }
        }
        assert_eq!(cols[8], "match");
        rows += 1;
    }
    assert_eq!(rows, 6_675);
}

#[test]
fn all_target_serializer_rows_match_fixstr_bytes() {
    let mut rows = 0usize;
    for line in SERIALIZERS.lines().skip(1) {
        let cols: Vec<_> = line.split('\t').collect();
        assert_eq!(cols.len(), 9, "malformed fixture row: {line}");
        let tag: u8 = cols[1].parse().unwrap();
        let chain = ChainName::from_tag(tag).unwrap();
        let mut output = b"previous".to_vec();
        chain.append_msgpack_fixstr(&mut output);
        assert_eq!(output[8..], parse_hex(cols[4]));
        assert_eq!(
            cols[6].parse::<usize>().unwrap(),
            cols[3].parse::<usize>().unwrap() + output.len() - 8
        );
        assert_eq!(cols[7], "0x8000000000000004");
        assert_eq!(cols[8], "match");
        rows += 1;
    }
    assert_eq!(rows, 360);
}

#[test]
fn exact_names_tags_and_success_words_are_bounded() {
    for chain in ChainName::ALL {
        assert_eq!(ChainName::from_tag(chain.tag()), Some(chain));
        assert_eq!(ChainName::from_name(chain.name()), Some(chain));
        assert_eq!(
            chain.tagged_result_word(),
            0x09 | ((chain.tag() as u64) << 8)
        );
    }
    assert_eq!(ChainName::from_tag(4), None);
    assert_eq!(ChainName::from_name("local"), None);
    assert_eq!(ChainName::from_name("Mainnet-extra"), None);
}

#[test]
fn reserve_sites_match_serializer_traces() {
    for row in SERIALIZERS.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        let chain = ChainName::from_tag(fields[1].parse().unwrap()).unwrap();
        let cap: usize = fields[2].parse().unwrap();
        let len: usize = fields[3].parse().unwrap();
        let plan = chain.fixstr_growth(len, cap).unwrap();
        let mut calls = Vec::new();
        if plan.marker.is_some() {
            calls.push(format!("{len}+1"));
        }
        if plan.payload.is_some() {
            calls.push(format!("{}+{}", len + 1, chain.name().len()));
        }
        if calls.is_empty() {
            calls.push("-".to_owned());
        }
        assert_eq!(calls.join(";"), fields[5], "{row}");
        let mut output = Vec::with_capacity(cap);
        output.resize(len, 0xcc);
        chain.append_msgpack_fixstr(&mut output);
        assert_eq!(
            output.capacity(),
            plan.payload.or(plan.marker).unwrap_or(cap)
        );
        assert_eq!(&output[len..], parse_hex(fields[4]));
        assert!(output[..len].iter().all(|&byte| byte == 0xcc));
    }
}

#[test]
fn byte_layout_limit_applies_to_doubled_capacity() {
    let max = isize::MAX as usize;
    let half = max / 2;
    let chain = ChainName::Mainnet;
    assert_eq!(
        chain.fixstr_growth(half, half).unwrap().marker,
        Some(max - 1)
    );
    assert_eq!(chain.fixstr_growth(half + 1, half + 1), None);
    assert_eq!(chain.fixstr_growth(half, half + 1), None);
    assert_eq!(chain.fixstr_growth(max - 8, max).unwrap().payload, None);
    assert_eq!(chain.fixstr_growth(max - 7, max), None);
    assert_eq!(chain.fixstr_growth(2, 1), None);
    assert_eq!(chain.fixstr_growth(0, usize::MAX), None);
}

#[test]
fn unknown_chain_preserves_spelling_and_declaration_order() {
    for chain in ChainName::ALL {
        assert_eq!(ChainName::try_from(chain.name()), Ok(chain));
    }
    for input in ["", "mainnet", "Local\0", "`é\n", "Sandbox "] {
        let error = ChainName::try_from(input).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("unknown variant `{input}`, expected one of `Local`, `Sandbox`, `Testnet`, `Mainnet`")
        );
    }
    assert_eq!(ChainName::from_bytes(b"Loca\xff"), None);
}
