use node115_abci::abci_hash::{
    ReductionNode, compute_reduction_node_root, encode_reduction_node,
    vtg_tracker::{
        P_CHILDREN, P_DATAFUL_VARIANT, P_DISCRIMINANT_CHILD, P_VARIANTS, PField, PFieldKind,
        VtgEntryValue, VtgP, VtgPError, VtgRecord, VtgTrackerRootInput, reduce_p_values,
        reduce_vtg_tracker,
    },
};

const PACKET: &str = "../../../research/work-items/RE-009-node115-vtg-p-variants";
const ARMS: &str =
    include_str!("../../../research/work-items/RE-009-node115-vtg-p-variants/arms.tsv");
const ORACLE: &str =
    include_str!("../../../research/work-items/RE-009-node115-vtg-p-variants/oracle.tsv");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn parse_hex(text: &str) -> usize {
    usize::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
}

/// One field as in `p_reference.field_text`: hex, `_` for an empty byte
/// string, `-` for an option's `None`, `+hex` for its `Some`, and `m`
/// followed by a map's `key=value` entries (each a field) joined by `.`.
fn field(text: &str) -> PField {
    match text {
        "_" => PField::Value(Vec::new()),
        "-" => PField::Optional(None),
        _ => match (text.strip_prefix('+'), text.strip_prefix('m')) {
            (Some(payload), _) => PField::Optional(Some(unhex(payload))),
            (_, Some("")) => PField::Map(Vec::new()),
            (_, Some(entries)) => PField::Map(
                entries
                    .split('.')
                    .map(|entry| {
                        let (key, value) = entry.split_once('=').unwrap();
                        (field(key), field(value))
                    })
                    .collect(),
            ),
            _ => PField::Value(unhex(text)),
        },
    }
}

/// `vv:field,field` as in `p_reference.spec_text`.
fn spec(text: &str) -> VtgP {
    let (variant, fields) = text.split_once(':').unwrap();
    let fields = if fields.is_empty() {
        Vec::new()
    } else {
        fields.split(',').map(field).collect()
    };
    VtgP::new(parse_hex(variant) as u8, fields).unwrap()
}

fn values(fields: Vec<Vec<u8>>) -> Vec<PField> {
    fields.into_iter().map(PField::from).collect()
}

/// Keys of `p_reference.entry_keys` (`vtg_reference.key`).
fn key<const N: usize>(seed: usize) -> [u8; N] {
    core::array::from_fn(|i| ((seed * 29 + i * 13 + 1) & 0xff) as u8)
}

fn records(text: &str) -> Vec<VtgRecord> {
    text.split('|')
        .enumerate()
        .map(|(r, record)| {
            let (option, entries) = record.split_once('/').unwrap();
            let candidate = (option != "-").then(|| spec(option));
            let entries = if entries.is_empty() {
                Vec::new()
            } else {
                entries
                    .split('&')
                    .enumerate()
                    .map(|(e, entry)| {
                        let (key_spec, counts) = entry.split_once('@').unwrap();
                        let (n32, n20) = counts.split_once('.').unwrap();
                        let seed = 16 * r + 4 * e;
                        let value = VtgEntryValue {
                            first: (0..n32.parse().unwrap())
                                .map(|i| key::<32>(seed + i))
                                .collect(),
                            second: (0..n20.parse().unwrap())
                                .map(|i| key::<20>(100 + seed + i))
                                .collect(),
                        };
                        (spec(key_spec), value)
                    })
                    .collect()
            };
            VtgRecord { candidate, entries }
        })
        .collect()
}

fn rows(kind: &str) -> Vec<Vec<&'static str>> {
    ORACLE
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|fields| fields[0] == kind)
        .collect()
}

fn check(node: &ReductionNode, preimage: &str, root: &str, label: &str) {
    assert_eq!(
        hex(&encode_reduction_node(node).unwrap()),
        preimage,
        "{label}"
    );
    assert_eq!(
        hex(&compute_reduction_node_root(node).unwrap()),
        root,
        "{label}"
    );
}

fn root(node: &ReductionNode) -> Vec<u8> {
    compute_reduction_node_root(node).unwrap().to_vec()
}

#[test]
fn variant_table_matches_the_derived_arms() {
    let kinds = [
        ("u8", PFieldKind::U8),
        ("u64", PFieldKind::U64),
        ("raw8", PFieldKind::Raw8),
        ("raw4", PFieldKind::Raw4),
        ("addr20", PFieldKind::Address),
        ("tagged4", PFieldKind::Tagged4),
        ("string", PFieldKind::Bytes),
        ("opt_u8", PFieldKind::OptionU8),
        ("opt_u64", PFieldKind::OptionU64),
        ("opt_raw8", PFieldKind::OptionRaw8),
        ("opt_raw4", PFieldKind::OptionRaw4),
        ("opt_string", PFieldKind::OptionBytes),
        ("map_str_str", PFieldKind::MapBytes),
        ("map_str_optstr", PFieldKind::MapBytesOptionBytes),
        ("unmapped", PFieldKind::Unmapped),
    ];
    let lines: Vec<_> = ARMS.lines().skip(1).collect();
    assert_eq!(lines.len(), P_VARIANTS.len(), "{PACKET}/arms.tsv");
    let mut used = Vec::new();
    for (variant, line) in lines.iter().enumerate() {
        let cols: Vec<_> = line.split('\t').collect();
        assert_eq!(parse_hex(cols[0]), variant);
        assert_eq!(
            parse_hex(cols[2]),
            variant,
            "discriminant is the variant index"
        );
        let (first, table_kinds) = P_VARIANTS[variant];
        let fields: Vec<_> = if cols[5] == "-" {
            Vec::new()
        } else {
            cols[5].split(' ').collect()
        };
        assert_eq!(fields.len(), table_kinds.len(), "variant {variant:#x}");
        assert_eq!(parse_hex(cols[4]), fields.len() + 1);
        for (index, field) in fields.iter().enumerate() {
            let (child, rest) = field.split_once("@+").unwrap();
            let parts: Vec<_> = rest.split(':').collect();
            assert_eq!(
                parse_hex(child),
                usize::from(first) + index,
                "variant {variant:#x}"
            );
            let kind = kinds.iter().find(|(name, _)| *name == parts[2]).unwrap().1;
            // The original table fixes all child indices and widths. The
            // later VTG replays bind previously unknown
            // descriptors to their visit and create methods.
            let kind = match (parts[1], kind) {
                ("0x6493f88", PFieldKind::Unmapped) => PFieldKind::InlineChoice,
                ("0x6493e70", PFieldKind::Unmapped) => PFieldKind::ThreeWay,
                ("0x648f8d8", PFieldKind::Unmapped) => PFieldKind::InnerVote,
                ("0x64940f0", PFieldKind::Unmapped) => PFieldKind::OptionalVote,

                ("0x6493f60", PFieldKind::Unmapped) => PFieldKind::BalanceChoice,
                ("0x6494050", PFieldKind::Unmapped) => PFieldKind::Group48,
                ("0x6494078", PFieldKind::Unmapped) => PFieldKind::MapBytesGroup,
                ("0x64940a0", PFieldKind::Unmapped) => PFieldKind::MapTagGroup,

                ("0x6493dd0", PFieldKind::Unmapped) => PFieldKind::Group104,
                ("0x6493df8", PFieldKind::Unmapped) => PFieldKind::Group56,
                ("0x6494028", PFieldKind::Unmapped) => PFieldKind::Group168,

                ("0x6493d80", PFieldKind::Unmapped) => PFieldKind::Tag3,
                ("0x6493da8", PFieldKind::Unmapped) => PFieldKind::OptionalRecord,
                ("0x6494000", PFieldKind::Unmapped) => PFieldKind::RecordChoice,

                ("0x6493c18", PFieldKind::Unmapped) => PFieldKind::NamedPairs,
                ("0x6491580", PFieldKind::Unmapped) => PFieldKind::Dwords,
                ("0x6493d30", PFieldKind::Unmapped) => PFieldKind::Words,
                ("0x6493e20", PFieldKind::Unmapped) => PFieldKind::Addresses,

                ("0x6493bf0", PFieldKind::Unmapped) => PFieldKind::MapBytesU64,
                ("0x6493c40", PFieldKind::Unmapped) => PFieldKind::MapBytesRaw4,
                ("0x6493c68", PFieldKind::Unmapped) => PFieldKind::MapBytesU8,
                ("0x6493c90", PFieldKind::Unmapped) => PFieldKind::MapBytesU8,
                ("0x6493cb8", PFieldKind::Unmapped) => PFieldKind::MapRaw32U8,
                ("0x6493ce0", PFieldKind::Unmapped) => PFieldKind::MapAddressU8,
                ("0x6493f10", PFieldKind::Unmapped) => PFieldKind::MapU64U8,

                ("0x648f798" | "0x6493f38", PFieldKind::Unmapped) => PFieldKind::U8,
                ("0x6493fb0", PFieldKind::Unmapped) => PFieldKind::OptionTag3,
                ("0x6493fd8", PFieldKind::Unmapped) => PFieldKind::Tag3,
                ("0x64940c8", PFieldKind::Unmapped) => PFieldKind::Tag4,
                ("0x6494140", PFieldKind::Unmapped) => PFieldKind::TaggedPair,
                ("0x64941b8" | "0x64941e0", PFieldKind::Unmapped) => PFieldKind::WordChoice,
                ("0x6494208", PFieldKind::Unmapped) => PFieldKind::OptionalReversePair,
                _ => kind,
            };
            assert_eq!(
                table_kinds[index], kind,
                "variant {variant:#x} field {index}"
            );
            assert!(kind.is_mapped(), "{field}");
            assert_eq!(Some(parse_hex(parts[3])), kind.size(), "{field}");
            if let Some(width) = kind.width() {
                assert_eq!(parse_hex(parts[3]), width);
            }
            used.push(parse_hex(child));
        }
    }
    assert_eq!(used, (0..P_DISCRIMINANT_CHILD).collect::<Vec<_>>());
    assert_eq!(P_CHILDREN, P_DISCRIMINANT_CHILD + 1);
}

#[test]
fn p_subtrees_match_the_emulated_oracle() {
    let rows = rows("p");
    assert_eq!(rows.len(), 119);
    for row in rows {
        let values: Vec<_> = row[1].split(';').map(spec).collect();
        check(&reduce_p_values(&values), row[2], row[3], row[1]);
    }
}

#[test]
fn slot32_trackers_with_p_match_the_emulated_oracle() {
    let rows = rows("slot32");
    assert_eq!(rows.len(), 7);
    for row in rows {
        let name = if row[1] == "-" {
            Vec::new()
        } else {
            unhex(row[1])
        };
        let input = VtgTrackerRootInput {
            name,
            records: records(row[2]),
        };
        check(&reduce_vtg_tracker(&input), row[3], row[4], row[2]);
    }
}

#[test]
fn invalid_variants_and_malformed_values_are_rejected() {
    assert_eq!(VtgP::new(114, vec![]), Err(VtgPError::UnknownVariant(114)));
    assert_eq!(
        VtgP::new(P_DATAFUL_VARIANT, values(vec![vec![0; 0xf0]])),
        Err(VtgPError::FieldShape {
            variant: 0x4d,
            field: 0
        })
    );
    assert_eq!(
        VtgP::new(2, values(vec![vec![0; 0x20]])),
        Err(VtgPError::FieldShape {
            variant: 2,
            field: 0
        })
    );
    assert_eq!(
        VtgP::new(0x19, values(vec![vec![0; 20]])),
        Err(VtgPError::FieldCount {
            variant: 0x19,
            expected: 2,
            got: 1
        })
    );
    assert_eq!(
        VtgP::new(0x19, values(vec![vec![0; 20], vec![0; 2]])),
        Err(VtgPError::FieldWidth {
            variant: 0x19,
            field: 1,
            expected: 1,
            got: 2
        })
    );
    assert!(VtgP::new(0x12, vec![]).is_ok());
    // Byte strings take any length, including none; variant 0 has the
    // string visit's second copy 0x4507070.
    assert!(VtgP::new(0x2a, values(vec![vec![0; 8], vec![], vec![7; 300]])).is_ok());
    assert!(VtgP::new(0, values(vec![vec![7; 3]])).is_ok());
    // Options: shape, payload width and the payloads that read as None.
    assert_eq!(
        VtgP::new(0x29, values(vec![vec![0; 8]])),
        Err(VtgPError::FieldShape {
            variant: 0x29,
            field: 0
        })
    );
    assert_eq!(
        VtgP::new(0x01, vec![PField::Optional(Some(vec![0; 8]))]),
        Err(VtgPError::FieldShape {
            variant: 0x01,
            field: 0
        })
    );
    assert_eq!(
        VtgP::new(0x29, vec![PField::Optional(Some(vec![0; 7]))]),
        Err(VtgPError::FieldWidth {
            variant: 0x29,
            field: 0,
            expected: 8,
            got: 7
        })
    );
    assert_eq!(
        VtgP::new(
            0x26,
            vec![PField::Optional(Some(vec![0; 8])), PField::Optional(None)]
        ),
        Err(VtgPError::NoneNiche {
            variant: 0x26,
            field: 0
        })
    );
    let mut fields = vec![PField::Optional(None); 7];
    fields.push(PField::Optional(Some(vec![2])));
    assert_eq!(
        VtgP::new(0x5a, fields.clone()),
        Err(VtgPError::NoneNiche {
            variant: 0x5a,
            field: 7
        })
    );
    fields[7] = PField::Optional(Some(vec![1]));
    assert!(VtgP::new(0x5a, fields).is_ok());
    assert!(VtgP::new(0x29, vec![PField::Optional(Some(vec![0; 8]))]).is_ok());
    assert!(VtgP::new(0x36, vec![PField::Optional(Some(Vec::new()))]).is_ok());
    // Maps take entries only; other kinds reject them.
    assert_eq!(
        VtgP::new(0x13, values(vec![vec![0; 0x20]])),
        Err(VtgPError::FieldShape {
            variant: 0x13,
            field: 0
        })
    );
    assert_eq!(
        VtgP::new(0x13, vec![PField::Optional(None)]),
        Err(VtgPError::FieldShape {
            variant: 0x13,
            field: 0
        })
    );
    assert_eq!(
        VtgP::new(0x03, vec![PField::Map(Vec::new())]),
        Err(VtgPError::FieldShape {
            variant: 0x03,
            field: 0
        })
    );
    assert!(VtgP::new(0x13, vec![PField::Map(Vec::new())]).is_ok());
    let entry = |key: PField, value: PField| vec![PField::Map(vec![(key, value)])];
    let (empty, long) = (PField::Value(Vec::new()), PField::Value(vec![7; 300]));
    assert!(VtgP::new(0x15, entry(empty.clone(), long.clone())).is_ok());
    // Map keys and values have their own kinds: string keys, and string or
    // option string values.
    assert_eq!(
        VtgP::new(0x15, entry(PField::Optional(None), long.clone())),
        Err(VtgPError::FieldShape {
            variant: 0x15,
            field: 0
        })
    );
    assert_eq!(
        VtgP::new(0x15, entry(empty.clone(), PField::Optional(None))),
        Err(VtgPError::FieldShape {
            variant: 0x15,
            field: 0
        })
    );
    assert_eq!(
        VtgP::new(0x64, entry(empty.clone(), long.clone())),
        Err(VtgPError::FieldShape {
            variant: 0x64,
            field: 0
        })
    );
    assert_eq!(
        VtgP::new(0x66, entry(empty.clone(), PField::Map(Vec::new()))),
        Err(VtgPError::FieldShape {
            variant: 0x66,
            field: 0
        })
    );
    assert!(VtgP::new(0x64, entry(empty.clone(), PField::Optional(None))).is_ok());
    assert!(VtgP::new(0x6d, entry(long, PField::Optional(Some(Vec::new())))).is_ok());
}

#[test]
fn controls_change_the_root() {
    let base = spec("19:0c192633404d5a6774818e9ba8b5c2cfdce9f603,1d");
    let base_root = root(&reduce_p_values(std::slice::from_ref(&base)));
    // Same field bytes under another variant with the same field kinds
    // (0x1b: address, byte): other children and another discriminant.
    let moved = VtgP::new(0x1b, base.fields().to_vec()).unwrap();
    assert_ne!(root(&reduce_p_values(&[moved])), base_root);
    // One field byte changed.
    let mut fields = base.fields().to_vec();
    let PField::Value(byte) = &mut fields[1] else {
        unreachable!()
    };
    byte[0] ^= 1;
    assert_ne!(
        root(&reduce_p_values(&[VtgP::new(0x19, fields).unwrap()])),
        base_root
    );
    // The LE64 length prefix keeps two byte strings apart in one child:
    // "ab" then "c" differs from "a" then "bc" (variant 0x03, child 3).
    let strings = |a: &[u8], b: &[u8]| {
        root(&reduce_p_values(&[
            VtgP::new(0x03, values(vec![a.to_vec()])).unwrap(),
            VtgP::new(0x03, values(vec![b.to_vec()])).unwrap(),
        ]))
    };
    assert_ne!(strings(b"ab", b"c"), strings(b"a", b"bc"));
    // Options: None, Some of an empty string and two Nones all differ; the
    // payload of a Some matters; a None leaves child 0 of the option absent.
    let option = |values: &[Option<&[u8]>]| {
        let values: Vec<_> = values
            .iter()
            .map(|value| {
                VtgP::new(0x36, vec![PField::Optional(value.map(<[u8]>::to_vec))]).unwrap()
            })
            .collect();
        root(&reduce_p_values(&values))
    };
    let (empty, a, b): (&[u8], &[u8], &[u8]) = (b"", b"a", b"b");
    let none = option(&[None]);
    assert_ne!(none, option(&[Some(empty)]));
    assert_ne!(none, option(&[None, None]));
    assert_ne!(option(&[Some(a)]), option(&[Some(b)]));
    assert_ne!(option(&[Some(a), None]), option(&[None, Some(a)]));
    // Maps: keys and values go to separate children, so swapping a key with
    // its value, moving a byte between them, reordering entries or adding an
    // empty map (count child only) all change the root.
    type Entries<'a> = &'a [(&'a [u8], &'a [u8])];
    let map = |maps: &[Entries]| {
        let values: Vec<_> = maps
            .iter()
            .map(|entries| {
                let entries = entries
                    .iter()
                    .map(|(key, value)| {
                        (PField::Value(key.to_vec()), PField::Value(value.to_vec()))
                    })
                    .collect();
                VtgP::new(0x13, vec![PField::Map(entries)]).unwrap()
            })
            .collect();
        root(&reduce_p_values(&values))
    };
    let (ab, c, bc): (&[u8], &[u8], &[u8]) = (b"ab", b"c", b"bc");
    let one = map(&[&[(a, b)]]);
    assert_ne!(one, map(&[&[(b, a)]]));
    assert_ne!(map(&[&[(ab, c)]]), map(&[&[(a, bc)]]));
    assert_ne!(map(&[&[(a, b), (c, ab)]]), map(&[&[(c, ab), (a, b)]]));
    assert_ne!(one, map(&[&[(a, b)], &[]]));
    assert_ne!(map(&[&[]]), map(&[&[(empty, empty)]]));
    // Maps of option strings: a None value differs from Some(""), from a
    // missing entry and from the same entry in a string map (0x13 and 0x64
    // use other children, so compare the option map with itself).
    let optional = |entries: &[(&[u8], Option<&[u8]>)]| {
        let entries = entries
            .iter()
            .map(|(key, value)| {
                (
                    PField::Value(key.to_vec()),
                    PField::Optional(value.map(<[u8]>::to_vec)),
                )
            })
            .collect();
        root(&reduce_p_values(&[VtgP::new(
            0x64,
            vec![PField::Map(entries)],
        )
        .unwrap()]))
    };
    let none = optional(&[(a, None)]);
    assert_ne!(none, optional(&[(a, Some(empty))]));
    assert_ne!(none, optional(&[]));
    assert_ne!(none, optional(&[(b, None)]));
    assert_ne!(
        optional(&[(a, Some(b)), (c, None)]),
        optional(&[(a, None), (c, Some(b))])
    );
    // Visit order of two values matters (children accumulate in order).
    let other = spec("19:d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cd,e7");
    assert_ne!(
        root(&reduce_p_values(&[base.clone(), other.clone()])),
        root(&reduce_p_values(&[other, base.clone()]))
    );
    // Some(P) differs from None, and from P moved into the +0xf0 map.
    let tracker = |record: VtgRecord| VtgTrackerRootInput {
        name: b"vtg".to_vec(),
        records: vec![record],
    };
    let some = root(&reduce_vtg_tracker(&tracker(VtgRecord {
        candidate: Some(base.clone()),
        entries: vec![],
    })));
    let none = root(&reduce_vtg_tracker(&tracker(VtgRecord::default())));
    let keyed = root(&reduce_vtg_tracker(&tracker(VtgRecord {
        candidate: None,
        entries: vec![(base, VtgEntryValue::default())],
    })));
    assert_ne!(some, none);
    assert_ne!(some, keyed);
    assert_ne!(none, keyed);
}

#[test]
fn sequence_kinds_require_typed_elements() {
    for (tag, kind) in [
        (0x06, PField::NamedPairs(vec![], vec![])),
        (0x0a, PField::Dwords(vec![])),
        (0x16, PField::Words(vec![])),
    ] {
        assert!(VtgP::new(tag, vec![kind]).is_ok());
        for wrong in [PField::Value(vec![]), PField::Addresses(vec![])] {
            assert_eq!(
                VtgP::new(tag, vec![wrong]),
                Err(VtgPError::FieldShape {
                    variant: tag,
                    field: 0
                })
            );
        }
    }
    let pair = vec![
        PField::Value(vec![0; 8]),
        PField::Addresses(vec![]),
        PField::Addresses(vec![]),
    ];
    assert!(VtgP::new(0x24, pair.clone()).is_ok());
    let mut wrong = pair;
    wrong[2] = PField::Value(vec![0; 20]);
    assert_eq!(
        VtgP::new(0x24, wrong),
        Err(VtgPError::FieldShape {
            variant: 0x24,
            field: 2
        })
    );
}

#[test]
fn nested_lists_check_count_and_inner_type() {
    for arm in [0x20, 0x22, 0x57] {
        let kind = P_VARIANTS[usize::from(arm)].1[0];
        let specs = kind.group().unwrap();
        for &(off, field) in specs {
            assert!(off + field.size().unwrap() <= kind.size().unwrap());
        }
        for entry in [
            PField::Group(vec![]),
            PField::Group(vec![PField::Optional(None); specs.len()]),
            PField::Value(vec![0; kind.size().unwrap()]),
        ] {
            // The nine fields of 0x57 are all optional.
            if arm == 0x57 && matches!(&entry,PField::Group(g) if g.len()==9) {
                assert!(VtgP::new(arm, vec![entry]).is_ok());
            } else {
                assert!(VtgP::new(arm, vec![entry]).is_err());
            }
        }
        assert!(
            VtgP::new(
                arm,
                vec![PField::Group(vec![PField::Group(vec![]); specs.len()])]
            )
            .is_err()
        );
    }
}

#[test]
fn choice_fields_have_disjoint_shapes() {
    for index in [3, 4] {
        assert!(VtgP::new(0x4b, vec![PField::Alternative(index, vec![])]).is_ok());
        assert!(
            VtgP::new(
                0x4b,
                vec![PField::Alternative(index, vec![PField::Value(vec![1])])]
            )
            .is_err()
        );
    }
    for index in [0, 1, 2, 5, 6, 255] {
        assert!(VtgP::new(0x4b, vec![PField::Alternative(index, vec![])]).is_err());
    }
    assert!(
        VtgP::new(
            0x4b,
            vec![PField::Alternative(2, vec![PField::Map(vec![])])]
        )
        .is_ok()
    );
    assert!(
        VtgP::new(
            0x4b,
            vec![PField::Alternative(2, vec![PField::Value(vec![0; 32])])]
        )
        .is_err()
    );
}

#[test]
fn inner_votes_require_checked_vote_streams() {
    use node115_abci::abci_hash::{validator_vote_key::VoteKey, vtg_tracker::VoteProjection};
    let vote = PField::Vote(VoteProjection::new(&VoteKey::V4(42, "a")).unwrap());
    assert!(VtgP::new(0x54, vec![vote.clone()]).is_ok());
    assert!(VtgP::new(0x5e, vec![vote.clone()]).is_err());
    assert!(VtgP::new(0x54, vec![PField::Value(vec![0; 176])]).is_err());
    assert!(
        VtgP::new(
            0x5e,
            vec![PField::Alternative(
                1,
                vec![PField::Alternative(5, vec![vote])]
            )]
        )
        .is_ok()
    );
    assert!(VtgP::new(0x5e, vec![PField::Alternative(1, vec![])]).is_err());
}

#[test]
fn low_word_switch_defines_every_payload_child_exactly_once() {
    let mut children = Vec::new();
    for tag in 0..18 {
        let arm = PFieldKind::InlineChoice.alternative(tag).unwrap();
        assert_eq!(arm.discriminant, 38);
        for &(child, offset, kind) in arm.fields {
            children.push(child);
            assert!(offset + kind.size().unwrap() <= 240);
        }
        assert!(VtgP::new(P_DATAFUL_VARIANT, vec![PField::Alternative(tag, vec![])]).is_err());
    }
    assert_eq!(children, (0..38).collect::<Vec<_>>());
    assert!(PFieldKind::InlineChoice.alternative(18).is_none());
}

#[test]
fn list_visitors_reject_incomplete_or_invalid_columns_before_reduction() {
    use PFieldKind::{Address, Tag4};
    use node115_abci::abci_hash::vtg_tracker::reduce_field_lists;
    let address = Some(PField::Value(vec![3; 20]));
    let ordinal = Some(PField::Value(vec![2]));
    let good = [address.clone(), ordinal.clone()];
    for bad in [
        [address.clone(), None],
        [None, ordinal.clone()],
        [Some(PField::Value(vec![0; 19])), ordinal],
        [address, Some(PField::Value(vec![4]))],
    ] {
        assert!(reduce_field_lists([Address, Tag4], [good.clone(), bad]).is_none());
    }
    assert!(reduce_field_lists([Address, Tag4], [good]).is_some());
}
