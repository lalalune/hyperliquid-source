//! RE-010. Local guards and exchange call arguments in five #115 wrappers.
use action_dispatch::{
    action_wire::Address,
    admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD as LIMIT,
    aliases::{AliasTable, Overrides},
    checks::TradingState,
    selection::{
        ActionView, Admission, DispatchError, HandlerArgs, HandlerContext, HandlerResult,
        SelectorState,
    },
};
use std::collections::{BTreeMap, BTreeSet};
use DispatchError::{Overflow, Rejected, Truncated};
use HandlerResult::{Forwarded, Success};

const CALLER: Address = [0x45; 20];
const ALIAS: Address = [0x76; 20];

fn put(raw: &mut [u8], at: usize, word: u64) {
    raw[at..at + 8].copy_from_slice(&word.to_le_bytes());
}

fn action(index: u64) -> [u8; 40] {
    let mut raw = [0; 40];
    put(&mut raw, 0, index + 0x86);
    raw
}

fn run<'a>(
    raw: &'a [u8],
    state: &mut TradingState,
    context: &HandlerContext,
    restricted: &[Address],
) -> Result<HandlerResult<HandlerArgs<'a>>, DispatchError> {
    let mut admission = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(CALLER, ALIAS)])),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        selector: &SelectorState::default(),
        restricted: &restricted.iter().copied().collect::<BTreeSet<_>>(),
        state,
        accounts: &mut Default::default(),
    };
    admission.handle(
        ActionView::inline(raw),
        CALLER,
        context,
        |_, _| panic!("unexpected lookup"),
        |call| {
            assert_eq!((call.original, call.effective), (CALLER, ALIAS));
            assert_eq!(
                call.action.arguments(),
                Ok(HandlerArgs::Borrowed(&raw[8..]))
            );
            call.arguments
        },
    )
}

fn handle(raw: &[u8]) -> Result<HandlerResult<HandlerArgs<'_>>, DispatchError> {
    let mut state = TradingState::default();
    state.spot.frozen = vec![None, Some(BTreeSet::from([ALIAS]))];
    run(raw, &mut state, &HandlerContext::default(), &[])
}

#[test]
fn system_bole_preserves_the_kind_and_ignores_the_absent_word() {
    let mut raw = action(56);
    put(&mut raw, 16, u64::MAX);
    put(&mut raw, 24, 2);
    assert_eq!(handle(&raw[..32]), Err(Rejected(0xfa)));
    put(&mut raw, 24, 1);
    assert_eq!(handle(&raw[..32]), Err(Truncated));
    raw[32..].fill(0xc6);
    let expected = |amount| {
        Ok(Forwarded(HandlerArgs::SystemBole {
            amount,
            token: 1,
            kind: 0xc6,
        }))
    };
    assert_eq!(handle(&raw[..33]), expected(None));
    put(&mut raw, 8, 1);
    for value in [0, 1, LIMIT - 1, LIMIT, u64::MAX] {
        put(&mut raw, 16, value);
        let want = match value {
            0 => Err(Rejected(0x172)),
            LIMIT.. => Err(Overflow(value)),
            _ => expected(Some(value)),
        };
        assert_eq!(handle(&raw), want);
    }
    // The test at 0x2c0bd67 compares the whole word to zero.
    put(&mut raw, 8, 1 << 63);
    put(&mut raw, 16, 7);
    assert_eq!(handle(&raw), expected(Some(7)));
    put(&mut raw, 16, 0);
    assert_eq!(handle(&raw[..32]), Err(Truncated));
    put(&mut raw, 24, 2);
    assert_eq!(handle(&raw), Err(Rejected(0xfa)));
}

#[test]
fn deploy_checks_token_before_using_the_twenty_byte_key() {
    let mut raw = action(58);
    put(&mut raw, 8, u64::MAX);
    assert_eq!(handle(&raw[..16]), Err(Rejected(0xfa)));
    put(&mut raw, 8, 1);
    let user = std::array::from_fn(|i| 0x9f - i as u8);
    raw[16..36].copy_from_slice(&user);
    raw[36..].fill(0x82);
    assert_eq!(handle(&raw[..35]), Err(Truncated));
    let Ok(Forwarded(HandlerArgs::DeployerSendToEvmForFrozenUser { user: who, token })) =
        handle(&raw)
    else {
        panic!("wrong transfer")
    };
    assert_eq!(who, &user);
    assert_eq!(who.as_ptr(), raw[16..].as_ptr());
    assert_eq!(token, 1);
}

#[test]
fn finalize_mode_precedes_the_token_and_forwards_the_original_prefix() {
    let mut ctx = HandlerContext {
        mode_b9a: 3,
        ..Default::default()
    };
    let mut state = TradingState::default();
    state.spot.frozen.push(None);
    let mut raw = action(67);
    assert_eq!(
        run(&raw[..8], &mut state, &ctx, &[ALIAS]),
        Err(Rejected(0x120))
    );
    assert_eq!(run(&raw[..8], &mut state, &ctx, &[]), Err(Rejected(0x91)));
    ctx.flag_37d9 = true;
    assert_eq!(run(&raw[..31], &mut state, &ctx, &[]), Err(Truncated));
    put(&mut raw, 24, 1);
    assert_eq!(run(&raw, &mut state, &ctx, &[]), Err(Rejected(0xfa)));
    put(&mut raw, 24, 0);
    put(&mut raw, 8, 0x1223_3445_5667_7889);
    put(&mut raw, 16, u64::MAX);
    for (mode, flag) in [(3, true), (2, false), (4, false)] {
        ctx.mode_b9a = mode;
        ctx.flag_37d9 = flag;
        let Ok(Forwarded(HandlerArgs::FinalizeEvmContract { token, prefix })) =
            run(&raw[..32], &mut state, &ctx, &[])
        else {
            panic!("wrong finalization")
        };
        assert_eq!(token, 0);
        assert_eq!(prefix, &raw[8..24]);
        assert_eq!(prefix.as_ptr(), raw[8..].as_ptr());
    }
}

#[test]
fn modify_uses_the_low_byte_and_never_creates_an_entry_for_two() {
    let mut state = TradingState::default();
    let mut ctx = HandlerContext::default();
    let mut raw = action(65);
    raw[8..12].copy_from_slice(&0xfeff_0102u32.to_le_bytes());
    assert_eq!(run(&raw[..11], &mut state, &ctx, &[]), Err(Truncated));
    assert_eq!(run(&raw, &mut state, &ctx, &[]), Err(Rejected(0x92)));
    ctx.evm_enabled = true;
    for byte in [2, 0, 1, 2, 0xff] {
        raw[8] = byte;
        let previous = state.evm_users.get(&CALLER).copied();
        assert_eq!(run(&raw[..12], &mut state, &ctx, &[]), Ok(Success));
        assert_eq!(
            state.evm_users.get(&CALLER).copied(),
            if byte == 2 { previous } else { Some(byte) }
        );
        assert!(!state.evm_users.contains_key(&ALIAS));
    }
}

#[test]
fn schedule_bypasses_both_prior_keys_but_preserves_the_guard_error_word() {
    let mut state = TradingState::default();
    let mut raw = action(18);
    put(&mut raw, 8, 1);
    put(&mut raw, 16, LIMIT);
    let ctx = HandlerContext::default();
    assert_eq!(
        run(&raw, &mut state, &ctx, &[CALLER, ALIAS]),
        Err(Overflow(1))
    );
    for index in [56, 58, 65, 67] {
        for user in [CALLER, ALIAS] {
            assert_eq!(
                run(&action(index), &mut state, &ctx, &[user]),
                Err(Rejected(0x120))
            );
        }
    }
}
