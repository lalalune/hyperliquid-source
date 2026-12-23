//! RE-010. Transfer handlers at the exchange call boundaries.
use action_dispatch::{
    action_wire::Address,
    admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD as LIMIT,
    aliases::{hash_address, AliasRow, AliasTable, Overrides},
    checks::TradingState,
    selection::{
        ActionView, Admission, DispatchError, HandlerArgs, HandlerContext, HandlerResult,
        SelectorState,
    },
    transfers::{parse_address, Transfer},
};
use std::collections::{BTreeMap, BTreeSet};
use DispatchError::{Overflow, Rejected, Truncated};

const USER: Address = [0x11; 20];
const EFFECTIVE: Address = [0x22; 20];
const DEST: Address = [0xab; 20];
const DEST_TEXT: &str = "0xAbAbabababababababababababababababababab";
const USER_TEXT: &str = "1111111111111111111111111111111111111111";

fn put(raw: &mut [u8], at: usize, value: u64) {
    raw[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn action(index: u64) -> [u8; 192] {
    let mut raw = [0; 192];
    put(&mut raw, 0, 0x86 + index);
    raw
}

fn context(class: u8) -> HandlerContext {
    HandlerContext {
        transfer_classes: BTreeMap::from([(USER, class), (EFFECTIVE, 4)]),
        token_decimals: BTreeMap::from([(1, 2)]),
        ..Default::default()
    }
}

fn run<'a>(
    raw: &'a mut [u8],
    fields: &'a [(usize, &'a [u8])],
    ctx: &HandlerContext,
    rows: &[AliasRow],
) -> Result<Transfer<'a>, DispatchError> {
    match run_with_sends(raw, fields, ctx, rows, false)? {
        HandlerArgs::Transfer(request) => Ok(request),
        _ => panic!("exchange call expected"),
    }
}

fn run_with_sends<'a>(
    raw: &'a mut [u8],
    fields: &'a [(usize, &'a [u8])],
    ctx: &HandlerContext,
    rows: &[AliasRow],
    sends_disabled: bool,
) -> Result<HandlerArgs<'a>, DispatchError> {
    for (at, s) in fields {
        put(raw, at + 16, s.len() as u64);
    }
    let mut state = TradingState::default();
    state.users.insert(EFFECTIVE, None);
    state.spot.frozen.resize(2, None);
    state.dexes.resize_with(2, Default::default);
    state.dexes[1].name = Some(b"pool".to_vec());
    let mut selector = SelectorState {
        sends_disabled,
        ..Default::default()
    };
    selector.token_names.insert(b"T".to_vec(), 1);
    // The #115 agent fixtures have up to four rows in a 16-bucket table.
    // The final control group mirrors the first for an unaligned probe.
    let mut controls = [0xff; 32];
    let mut buckets = [0; 16];
    assert!(rows.len() < buckets.len());
    for (i, row) in rows.iter().enumerate() {
        let hash = hash_address(0, 0, &row.key);
        let mut slot = hash as usize & 15;
        while controls[slot] != 0xff {
            slot = (slot + 1) & 15;
        }
        controls[slot] = (hash >> 57) as u8;
        controls[slot + 16] = controls[slot];
        buckets[slot] = i;
    }
    let mut admission = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, EFFECTIVE), (DEST, EFFECTIVE)])),
        aliases: AliasTable {
            rows,
            controls: &controls,
            buckets: &buckets,
            seeds: [0; 2],
        },
        restricted: &BTreeSet::new(),
        selector: &selector,
        state: &mut state,
        accounts: &mut Default::default(),
    };
    let reply = admission.handle(
        ActionView {
            strings: fields,
            ..ActionView::inline(raw)
        },
        USER,
        ctx,
        |_, _| panic!("unexpected selector"),
        |call| {
            assert_eq!((call.original, call.effective), (USER, EFFECTIVE));
            call.arguments
        },
    )?;
    let HandlerResult::Forwarded(request) = reply else {
        panic!("exchange call expected")
    };
    Ok(request)
}

#[test]
fn address_suffix_allows_zero_padding_and_mixed_hex_only() {
    for input in [
        DEST_TEXT,
        &DEST_TEXT[2..],
        &format!("0x0000{}", &DEST_TEXT[2..]),
    ] {
        assert_eq!(parse_address(input), Ok(DEST));
    }
    for input in [
        "",
        &DEST_TEXT[3..],
        &format!("0X{}", &DEST_TEXT[2..]),
        &format!("1{}", &DEST_TEXT[2..]),
        &format!("é{}", &DEST_TEXT[3..]),
        &format!(" {} ", &DEST_TEXT[4..]),
        &format!("0x{}g", &DEST_TEXT[3..]),
    ] {
        assert_eq!(parse_address(input), Err(Rejected(0xbb)), "{input}");
    }
    assert_eq!(parse_address(&"0".repeat(100)), Ok([0; 20]));
}

#[test]
fn usd_clones_first_text_and_checks_original_class_before_lengths() {
    let mut a = action(40);
    put(&mut a, 0x58, 17);
    let long = [b'1'; 101];
    for class in [0, 1, 2, 3, 4, 5] {
        let mut ctx = context(class);
        if class >= 3 {
            assert_eq!(run(&mut a, &[(8, &long)], &ctx, &[]), Err(Rejected(0x185)));
        }
        ctx.flag_7b8 = class == 4;
        ctx.flag_7b9 = class != 4;
        assert_eq!(run(&mut a, &[(8, &long)], &ctx, &[]), Err(Rejected(0x158)));
        assert_eq!(
            run(&mut a, &[(8, b"user"), (32, &long)], &ctx, &[]),
            Err(Rejected(0x158))
        );
        assert_eq!(
            run(&mut a, &[(8, b"user"), (32, b"raw")], &ctx, &[]),
            Ok(Transfer::Usd {
                destination: "user".into(),
                amount: "raw",
                time: 17
            })
        );
    }
}

#[test]
fn spot_class_then_destination_then_tolerant_units() {
    let mut raw = action(29);
    put(&mut raw, 0x70, 456);
    for (token, class, error) in [("?", 4, 0x107), ("T", 4, 0x185), ("T", 0, 0xbb)] {
        assert_eq!(
            run(
                &mut raw,
                &[(32, token.as_bytes()), (8, b"bad")],
                &context(class),
                &[]
            ),
            Err(Rejected(error))
        );
    }
    for (text, expected) in [("0", 0), ("1.23", 123), ("1.230009", 123), ("1.0e-2", 1)] {
        assert_eq!(
            run(
                &mut raw,
                &[(8, DEST_TEXT.as_bytes()), (32, b"T"), (56, text.as_bytes())],
                &context(2),
                &[]
            ),
            Ok(Transfer::Spot {
                destination: DEST,
                token: 1,
                amount: expected,
                time: Some(456)
            })
        );
    }
    for (text, error) in [("1.23001", 0xac), ("-1", 0xac), ("NaN", 0xb0)] {
        assert_eq!(
            run(
                &mut raw,
                &[(8, DEST_TEXT.as_bytes()), (32, b"T"), (56, text.as_bytes())],
                &context(0),
                &[]
            ),
            Err(Rejected(error))
        );
    }
}

#[test]
fn system_spot_checks_token_before_class_and_only_blocks_four() {
    let mut raw = action(57);
    put(&mut raw, 8, 2);
    put(&mut raw, 16, LIMIT);
    raw[24..44].copy_from_slice(&DEST);
    let mut ctx = context(4);
    assert_eq!(run(&mut raw, &[], &ctx, &[]), Err(Rejected(0xfa)));
    put(&mut raw, 8, 1);
    assert_eq!(run(&mut raw, &[], &ctx, &[]), Err(Rejected(0x18a)));
    ctx.flag_7b8 = true;
    assert_eq!(run(&mut raw, &[], &ctx, &[]), Err(Overflow(LIMIT)));
    put(&mut raw, 16, LIMIT - 1);
    assert_eq!(run(&mut raw[..43], &[], &ctx, &[]), Err(Truncated));
    assert_eq!(
        run(&mut raw, &[], &context(3), &[]),
        Ok(Transfer::Spot {
            destination: DEST,
            token: 1,
            amount: LIMIT - 1,
            time: None
        })
    );
}

#[test]
fn system_asset_distinguishes_selector_tags_from_handler_tags() {
    let mut raw = action(71);
    let ctx = HandlerContext::default();
    raw[56..76].copy_from_slice(&DEST);
    for from in [None, Some(0)] {
        for to in [None, Some(1)] {
            put(&mut raw, 8, u64::from(from.is_some()));
            put(&mut raw, 16, from.unwrap_or(usize::MAX) as u64);
            put(&mut raw, 24, u64::from(to.is_some()));
            put(&mut raw, 32, to.unwrap_or(usize::MAX) as u64);
            assert_eq!(
                run(&mut raw, &[], &ctx, &[]),
                Ok(Transfer::Asset {
                    from,
                    to,
                    token: 0,
                    amount: 0,
                    destination: DEST,
                    sub_account: None,
                    nonce: None
                })
            );
        }
    }

    // Corrupt decoded words only. The selector compares the first low dword
    // to one at 0x2c0c7d1 and tests the whole second tag at 0x2c0c802.
    put(&mut raw, 16, 2);
    put(&mut raw, 32, 2);
    put(&mut raw, 40, 2);
    for (first, second, error) in [
        (1 << 32, 0, 0xfa),
        ((1 << 32) | 1, 0, 0x156),
        (2, 0, 0xfa),
        (0, 1 << 32, 0x156),
    ] {
        put(&mut raw, 8, first);
        put(&mut raw, 24, second);
        assert_eq!(run(&mut raw, &[], &ctx, &[]), Err(Rejected(error)));
    }
    // At 0x2c336d0 the amount gate precedes the full-width recheck
    // at 0x2c336de, which sees the high bits of the first tag.
    put(&mut raw, 8, 1 << 32);
    put(&mut raw, 24, 0);
    put(&mut raw, 40, 1);
    put(&mut raw, 48, LIMIT);
    assert_eq!(run(&mut raw, &[], &ctx, &[]), Err(Overflow(LIMIT)));
    put(&mut raw, 48, LIMIT - 1);
    assert_eq!(run(&mut raw, &[], &ctx, &[]), Err(Rejected(0x156)));
}

#[test]
fn system_asset_reaches_the_shared_transfer_without_a_nonce() {
    let mut raw = action(71);
    let ctx = HandlerContext::default();
    for (at, n) in [(8, 1), (16, 2), (24, 1), (32, 1), (40, 2), (48, LIMIT)] {
        put(&mut raw, at, n);
    }
    assert_eq!(run(&mut raw, &[], &ctx, &[]), Err(Rejected(0x156)));
    put(&mut raw, 16, 0);
    assert_eq!(run(&mut raw, &[], &ctx, &[]), Err(Rejected(0xfa)));
    put(&mut raw, 40, 1);
    assert_eq!(run(&mut raw, &[], &ctx, &[]), Err(Overflow(LIMIT)));
    put(&mut raw, 48, LIMIT - 1);
    raw[56..76].copy_from_slice(&DEST);
    raw[76] = 1;
    raw[77..97].copy_from_slice(&USER);
    assert_eq!(run(&mut raw[..96], &[], &ctx, &[]), Err(Truncated));
    assert_eq!(
        run(&mut raw, &[], &ctx, &[]),
        Ok(Transfer::Asset {
            from: Some(0),
            to: Some(1),
            token: 1,
            amount: LIMIT - 1,
            destination: DEST,
            sub_account: Some(USER),
            nonce: None
        })
    );
}

fn named(
    raw: &mut [u8],
    amount: &str,
    sub: &str,
    rows: &[AliasRow],
) -> Result<Transfer<'static>, DispatchError> {
    let fields: [(usize, &[u8]); 6] = [
        (8, DEST_TEXT.as_bytes()),
        (32, b"spot"),
        (56, b"pool"),
        (80, b"T"),
        (104, amount.as_bytes()),
        (128, sub.as_bytes()),
    ];
    let result = run(raw, &fields, &context(4), rows)?;
    let Transfer::Asset {
        from,
        to,
        token,
        amount,
        destination,
        sub_account,
        nonce,
    } = result
    else {
        unreachable!()
    };
    Ok(Transfer::Asset {
        from,
        to,
        token,
        amount,
        destination,
        sub_account,
        nonce,
    })
}

#[test]
fn agent_only_compares_indexed_owners_after_exact_amount_conversion() {
    for (index, nonce) in [(69, 115), (81, 37)] {
        let mut raw = action(index);
        put(&mut raw, 0x98, 37);
        put(&mut raw, 0xb8, 115);
        for (text, error) in [
            ("NaN", 0xb0),
            ("0", 0x172),
            ("1.230009", 0xac),
            ("-5", 0xac),
        ] {
            assert_eq!(named(&mut raw, text, "", &[]), Err(Rejected(error)));
        }
        let expected = |sub_account| Transfer::Asset {
            from: None,
            to: Some(1),
            token: 1,
            amount: 123,
            destination: DEST,
            sub_account,
            nonce: Some(nonce),
        };
        let plain = named(&mut raw, "1.23", "", &[]);
        assert_eq!(
            plain,
            if index == 69 {
                Ok(expected(None))
            } else {
                Err(Rejected(0x199))
            }
        );
        let owner = AliasRow {
            hash: 0,
            key: DEST,
            target: USER,
        };
        assert_eq!(named(&mut raw, "1.23", "", &[owner]), Ok(expected(None)));
        assert_eq!(
            named(&mut raw, "1.23", USER_TEXT, &[owner]),
            Ok(expected(Some(USER)))
        );
        assert_eq!(
            named(&mut raw, "1.23", DEST_TEXT, &[]),
            Ok(expected(Some(DEST)))
        );
        assert_eq!(named(&mut raw, "0", "bad", &[]), Err(Rejected(0xbb)));
    }
}

#[test]
fn last_header_before_first_then_amount_and_nonce() {
    let mut raw = action(69);
    let long = [b'0'; 101];
    let ctx = context(0);
    for (first, last, error) in [
        (&long[..], &b"bad"[..], 0xbb),
        (&b"bad"[..], &long[..], 0x158),
    ] {
        assert_eq!(
            run(&mut raw, &[(8, first), (80, b"T"), (128, last)], &ctx, &[]),
            Err(Rejected(error))
        );
    }
    assert_eq!(named(&mut raw[..191], "1.2", "", &[]), Err(Truncated));
}

#[test]
fn agent_uses_one_indexed_lookup_per_endpoint_and_forwards_the_original_addresses() {
    let cases = include_str!(
        "../../../research/work-items/RE-010-node115-agent-send-asset-entries/owners.tsv"
    );
    assert_eq!(cases.lines().count(), 225);
    for line in cases.lines().skip(1) {
        let mut fields = line.split('\t');
        let rows: Vec<_> = fields
            .next()
            .unwrap()
            .split(',')
            .filter(|s| *s != "-")
            .map(|s| {
                let (k, v) = s.split_at(40);
                let key = parse_address(k).unwrap();
                AliasRow {
                    hash: hash_address(0, 0, &key),
                    key,
                    target: parse_address(v).unwrap(),
                }
            })
            .collect();
        let sub = fields.next().unwrap();
        let sub = if sub == "-" { "" } else { sub };
        let dest = fields.next().unwrap();
        let tag = fields.next().unwrap().parse::<u16>().unwrap();
        assert_eq!(fields.next(), None);
        let mut raw = action(81);
        let nonce = 0x1234_5678_9abc_def0;
        put(&mut raw, 0x98, nonce);
        let texts: [(usize, &[u8]); 6] = [
            (8, dest.as_bytes()),
            (32, b"spot"),
            (56, b"pool"),
            (80, b"T"),
            (104, b"1.23"),
            (128, sub.as_bytes()),
        ];
        let result = run(&mut raw, &texts, &context(4), &rows);
        let expected = match tag {
            0x199 => Err(Rejected(0x199)),
            0x1a2 => Ok(Transfer::Asset {
                from: None,
                to: Some(1),
                token: 1,
                amount: 123,
                destination: parse_address(dest).unwrap(),
                sub_account: (!sub.is_empty()).then(|| parse_address(sub).unwrap()),
                nonce: Some(nonce),
            }),
            _ => panic!("unexpected tag {tag}"),
        };
        assert_eq!(result, expected, "{line}");
    }
}

fn registered_sub_account(owner: Address) -> AliasRow {
    AliasRow {
        hash: 0,
        key: DEST,
        target: owner,
    }
}

#[test]
fn sub_account_spot_checks_original_ownership_in_both_directions() {
    let mut raw = action(33);
    raw[0x38..0x4c].copy_from_slice(&DEST);
    let mut ctx = context(1);
    ctx.transfer_classes.insert(DEST, 2);
    for (direction, from, to) in [(0, DEST, USER), (1, USER, DEST)] {
        raw[0x4c] = direction;
        for rows in [&[][..], &[registered_sub_account(EFFECTIVE)]] {
            assert_eq!(
                run(&mut raw, &[(8, &[b'T'; 101])], &ctx, rows),
                Err(DispatchError::InvalidSubAccountTransfer { from, to })
            );
        }
        for (text, amount) in [("0", 0), ("1.23", 123), ("1.2300000000000001", 123)] {
            let fields: &[(usize, &[u8])] = &[(8, b"T"), (32, text.as_bytes())];
            assert_eq!(
                run(&mut raw, fields, &ctx, &[registered_sub_account(USER)]),
                Ok(Transfer::SubAccountSpot {
                    from,
                    to,
                    token: 1,
                    amount
                })
            );
        }
    }
}

#[test]
fn sub_account_spot_disabled_sends_precede_class_rejection() {
    let mut raw = action(33);
    raw[0x38..0x4c].copy_from_slice(&DEST);
    let fields: &[(usize, &[u8])] = &[(8, b"T"), (32, b"1")];
    let rows = [registered_sub_account(USER)];
    // At 0x2c189eb only the zero branch reaches the first class lookup.
    let mut ctx = context(4);
    ctx.transfer_classes.insert(DEST, 0);
    assert_eq!(
        run_with_sends(&mut raw, fields, &ctx, &rows, true),
        Err(Rejected(0x108))
    );
    assert_eq!(
        run_with_sends(&mut raw, fields, &ctx, &rows, false),
        Err(Rejected(0x185))
    );
}

#[test]
fn sub_account_spot_orders_the_class_owner_and_text_checks() {
    let mut raw = action(33);
    let mut ctx = context(3);
    assert_eq!(run(&mut raw[..8], &[], &ctx, &[]), Err(Rejected(0x185)));
    ctx.flag_7b9 = true;
    assert_eq!(run(&mut raw[..0x4b], &[], &ctx, &[]), Err(Truncated));
    raw[0x38..0x4c].copy_from_slice(&DEST);
    ctx.transfer_classes.insert(DEST, 4);
    assert_eq!(run(&mut raw[..0x4c], &[], &ctx, &[]), Err(Rejected(0x185)));
    ctx.flag_7b8 = true;
    assert_eq!(run(&mut raw[..0x4c], &[], &ctx, &[]), Err(Truncated));
    let rows = [registered_sub_account(USER)];
    for (name, amount, code) in [
        (&[b'a'; 101][..], &b"1"[..], 0x158),
        (b"unknown", &[b'0'; 101], 0x158),
        (b"unknown", &[b'0'; 100], 0x107),
        (&[b'a'; 100], b"x", 0x107),
        (b"T", b"NaN", 0xb0),
        (b"T", b"1.23001", 0xac),
    ] {
        assert_eq!(
            run(&mut raw, &[(8, name), (32, amount)], &ctx, &rows),
            Err(Rejected(code))
        );
    }
    raw[0x38..0x4c].copy_from_slice(&USER);
    assert_eq!(
        run(&mut raw, &[], &ctx, &[]),
        Err(DispatchError::InvalidSubAccountTransfer {
            from: USER,
            to: USER
        })
    );
}

#[test]
fn interpreted_class_transfers_preserve_the_requested_account_and_units() {
    let cases =
        include_str!("../../../research/work-items/RE-010-node115-usd-class-transfers/cases.txt");
    assert_eq!(cases.lines().count(), 586);
    for line in cases.lines() {
        let f: Vec<_> = line.split_ascii_whitespace().collect();
        assert_eq!(f.len(), 10);
        let num = |i: usize| f[i].parse::<u64>().unwrap();
        let mut raw = action(num(0));
        let text;
        let fields: &[(usize, &[u8])] = if num(0) == 51 {
            raw[0x48] = num(2) as u8;
            let hex = f[1];
            text = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
                .collect::<Vec<_>>();
            &[(8, &text)]
        } else {
            raw[0x10] = num(2) as u8;
            put(&mut raw, 8, num(1));
            &[]
        };
        let owner = num(3);
        let aliases = [AliasRow {
            hash: 0,
            key: DEST,
            target: if owner == 1 { USER } else { EFFECTIVE },
        }];
        let class = num(4) as u8;
        let flags = num(5);
        let mut ctx = context(class);
        ctx.transfer_classes.insert(DEST, class);
        ctx.flag_7b8 = flags & 1 != 0;
        ctx.flag_7b9 = flags & 2 != 0;
        let result = run_with_sends(
            &mut raw,
            fields,
            &ctx,
            &aliases[..usize::from(owner != 0)],
            flags & 4 != 0,
        );
        let account = || parse_address(f[7]).unwrap();
        let expected = match num(6) {
            0x1a2 => Ok(HandlerArgs::UsdClassTransfer {
                account: account(),
                direction: num(8) as u8,
                amount: num(9),
            }),
            0xeb => Err(DispatchError::SubAccountNotRegistered {
                caller: USER,
                account: account(),
            }),
            0x154 => Err(Overflow(num(9))),
            other => Err(Rejected(other as u16)),
        };
        assert_eq!(result, expected, "{line}");
    }
}

#[test]
fn class_transfer_checks_only_the_final_account_and_rejects_bad_views() {
    let mut raw = action(51);
    let sub = format!("1subaccount:{DEST_TEXT}");
    let fields = [(8, sub.as_bytes())];
    let alias = [AliasRow {
        hash: 0,
        key: DEST,
        target: USER,
    }];
    let mut ctx = context(4);
    ctx.transfer_classes.insert(DEST, 0);
    assert_eq!(
        run_with_sends(&mut raw, &fields, &ctx, &alias, false),
        Ok(HandlerArgs::UsdClassTransfer {
            account: DEST,
            amount: 1_000_000,
            direction: 1
        })
    );
    ctx.transfer_classes.insert(DEST, 3);
    assert_eq!(
        run_with_sends(&mut raw, &fields, &ctx, &alias, false),
        Err(Rejected(0x185))
    );
    for (index, at) in [(51, 0x48), (59, 0x10)] {
        let mut bytes = action(index);
        let fields: &[(usize, &[u8])] = if index == 51 { &[(8, b"0")] } else { &[] };
        assert_eq!(
            run(&mut bytes[..at], fields, &context(0), &[]),
            Err(Truncated)
        );
        bytes[at] = 3;
        assert_eq!(
            run(&mut bytes, fields, &context(0), &[]),
            Err(DispatchError::InvalidReference(at))
        );
    }
}
