//! RE-010. Inputs to 0x2c767d0 from the three user abstraction handlers.
use action_dispatch::{
    action_wire::Address,
    aliases::{AliasError, AliasRow, AliasTable, Overrides},
    checks::TradingState,
    selection::{
        ActionView, Admission, DispatchError, HandlerArgs, HandlerContext, HandlerResult,
        SelectorState,
    },
};
use std::collections::{BTreeMap, BTreeSet};

const USER: Address = [0x29; 20];
const EFFECTIVE: Address = [0x39; 20];
const SUB: Address = [0x55; 20];

fn action(index: u64, target: Address) -> [u8; 72] {
    let mut raw = [0xdc; 72];
    raw[..8].copy_from_slice(&(0x86 + index).to_le_bytes());
    raw[0x30..0x44].copy_from_slice(&target);
    raw
}

fn row(target: Address) -> AliasRow {
    AliasRow {
        hash: 0,
        key: SUB,
        target,
    }
}

fn handle<'a>(
    raw: &'a [u8],
    rows: &[AliasRow],
    restricted: &[Address],
) -> Result<HandlerResult<HandlerArgs<'a>>, DispatchError> {
    // SUB's override is deliberately insufficient for the indexed lookup.
    let mut admission = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, EFFECTIVE), (SUB, USER)])),
        aliases: AliasTable {
            rows,
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        restricted: &restricted.iter().copied().collect::<BTreeSet<_>>(),
        selector: &SelectorState::default(),
        state: &mut TradingState::default(),
        accounts: &mut Default::default(),
    };
    admission.handle(
        ActionView::inline(raw),
        USER,
        &HandlerContext::default(),
        |_, _| panic!("empty selector"),
        |call| {
            assert_eq!((call.original, call.effective), (USER, EFFECTIVE));
            call.arguments
        },
    )
}

fn expected(account: Address, mode: u32) -> HandlerResult<HandlerArgs<'static>> {
    HandlerResult::Forwarded(HandlerArgs::UserAbstraction {
        account,
        mode,
        flag: true,
    })
}

#[test]
fn original_caller_or_registered_sub_account_with_distinct_mode_encodings() {
    for account in [USER, SUB] {
        for index in [73, 76] {
            let mut raw = action(index, account);
            for (byte, first, second) in [(0, 1, 1), (1, 2, 4), (0x80, 129, 385), (0xff, 0, 766)] {
                raw[0x45] = byte;
                let mode = if index == 73 { first } else { second };
                assert_eq!(
                    handle(&raw[..0x46], &[row(USER)], &[]),
                    Ok(expected(account, mode))
                );
            }
        }
        let mut raw = action(77, account);
        for word in [0u32, 1, 4, 0xffeeddcc, u32::MAX] {
            raw[0x44..].copy_from_slice(&word.to_le_bytes());
            assert_eq!(handle(&raw, &[row(USER)], &[]), Ok(expected(account, word)));
        }
    }
}

#[test]
fn overrides_and_effective_ownership_do_not_replace_original_caller() {
    for index in [73, 76, 77] {
        let raw = action(index, SUB);
        for rows in [
            &[][..],
            &[row(EFFECTIVE)],
            &[row(SUB)],
            &[AliasRow {
                key: USER,
                ..row(USER)
            }],
        ] {
            assert_eq!(
                handle(&raw[..0x44], rows, &[]),
                Err(DispatchError::SubAccountNotRegistered {
                    caller: USER,
                    account: SUB
                })
            );
        }
        let end = if index == 77 { 0x48 } else { 0x46 };
        assert_eq!(
            handle(&raw[..end - 1], &[row(USER)], &[]),
            Err(DispatchError::Truncated)
        );
        assert_eq!(
            handle(&raw[..0x43], &[], &[]),
            Err(DispatchError::Truncated)
        );
        for key in [USER, EFFECTIVE] {
            assert_eq!(
                handle(&raw, &[], &[key]),
                Err(DispatchError::Rejected(0x120))
            );
        }
    }
}

#[test]
fn only_other_accounts_consult_indexed_ownership_after_override() {
    let corrupt = [row(USER), row(USER)];
    for index in [73, 76, 77] {
        assert_eq!(
            handle(&action(index, SUB), &corrupt, &[]),
            Err(DispatchError::Alias(AliasError::InvalidLayout))
        );
        assert!(handle(&action(index, USER), &corrupt, &[]).is_ok());
    }
}
