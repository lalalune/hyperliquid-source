//! RE-010. Transfer handlers at the exchange call boundaries.
use action_dispatch::{
    action_wire::Address,
    admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD as LIMIT,
    aliases::{AliasRow, AliasTable, Overrides},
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
    for (at, s) in fields {
        put(raw, at + 16, s.len() as u64);
    }
    let mut state = TradingState::default();
    state.users.insert(EFFECTIVE, None);
    state.spot.frozen.resize(2, None);
    state.dexes.resize_with(2, Default::default);
    state.dexes[1].name = Some(b"pool".to_vec());
    let mut selector = SelectorState::default();
    selector.token_names.insert(b"T".to_vec(), 1);
    let mut admission = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, EFFECTIVE), (DEST, EFFECTIVE)])),
        aliases: AliasTable {
            rows,
            controls: &[],
            buckets: &[],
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
    let HandlerResult::Forwarded(HandlerArgs::Transfer(request)) = reply else {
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
