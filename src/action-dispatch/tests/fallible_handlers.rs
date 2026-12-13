//! RE-010. Check the continuation boundary recovered in the fallible-handlers packet.
use action_dispatch::{
    action_wire::Address,
    aliases::{AliasTable, Overrides},
    checks::TradingState,
    selection::{
        ActionView, Admission, DispatchError, HandlerArgs, HandlerCall, HandlerContext,
        HandlerResult, SelectorState,
    },
};
use std::collections::{BTreeMap, BTreeSet};

const SENDER: Address = [0x11; 20];
const EFFECTIVE: Address = [0x23; 20];

fn action(index: u64) -> [u8; 80] {
    let mut raw = [0; 80];
    raw[..8].copy_from_slice(&(index + 0x86).to_le_bytes());
    raw
}

fn handle<'a>(
    raw: &'a [u8],
    selector: &SelectorState,
    state: &mut TradingState,
    evm_enabled: bool,
) -> Result<HandlerResult<HandlerArgs<'a>>, DispatchError> {
    let mut admission = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(SENDER, EFFECTIVE)])),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0, 0],
        },
        selector,
        restricted: &BTreeSet::new(),
        state,
        accounts: &mut Default::default(),
    };
    let context = HandlerContext {
        evm_enabled,
        // Exercise the post-selection, pre-amount boundary at 0x2c6bcf0.
        now: action_dispatch::set_referrer::Moment::new(719_163, 0, 0),
        transfer_classes: BTreeMap::from([(SENDER, 4)]),
        account_limits: Some(action_dispatch::account_windows::Limits {
            periods_ms: [1000, 2000],
            maxima: [1, 1],
        }),
        ..Default::default()
    };
    admission.handle(
        ActionView::inline(raw),
        SENDER,
        &context,
        |_, _| panic!("unexpected resolver"),
        |call: HandlerCall<'a>| {
            assert_eq!(call.effective, EFFECTIVE);
            assert_eq!(call.original, SENDER);
            assert_eq!(call.action.bytes, raw);
            assert_eq!(
                call.action.arguments().unwrap(),
                HandlerArgs::Borrowed(&raw[8..])
            );
            call.arguments
        },
    )
}

#[test]
fn deposits_project_different_words_after_selection() {
    let mut state = TradingState::default();
    state.spot.frozen.push(None);
    let mut selector = SelectorState::default();
    for (index, offset) in [(62, 40), (91, 8)] {
        let mut raw = action(index);
        raw[8..].fill(0xa5);
        selector.deposit_token = None;
        assert_eq!(
            handle(&raw[..8], &selector, &mut state, false),
            Err(DispatchError::Rejected(0x10a))
        );
        selector.deposit_token = Some(0);
        assert_eq!(
            handle(&raw[..offset + 7], &selector, &mut state, false),
            Err(DispatchError::Truncated)
        );
        for amount in [0, 1, 0x0123_4567_89ab_cdef, u64::MAX] {
            raw[offset..offset + 8].copy_from_slice(&amount.to_le_bytes());
            assert_eq!(
                handle(&raw[..offset + 8], &selector, &mut state, false),
                Ok(HandlerResult::Forwarded(HandlerArgs::PrepareStakeDeposit {
                    class: 4,
                    token: 0,
                    amount,
                }))
            );
        }
    }
}

#[test]
fn evm_guard_runs_after_selection_and_both_admission_checks() {
    use DispatchError::Rejected;
    let mut state = TradingState::default();
    state.dexes.push(Default::default());
    state.spot.frozen.push(None);
    let mut selector = SelectorState::default();
    let raw = action(75);
    assert_eq!(
        handle(&raw, &selector, &mut state, false),
        Err(Rejected(0x107))
    );
    selector.token_names.insert(Vec::new(), 0);
    state.spot.frozen[0] = Some(BTreeSet::from([EFFECTIVE]));
    assert_eq!(
        handle(&raw, &selector, &mut state, false),
        Err(Rejected(0x16e))
    );
    state.spot.frozen[0] = None;
    assert_eq!(
        handle(&raw, &selector, &mut state, false),
        Err(Rejected(0x36))
    );
    state.users.insert(EFFECTIVE, None);
    assert_eq!(
        handle(&raw, &selector, &mut state, false),
        Err(Rejected(0x92))
    );
    assert_eq!(state.users[&EFFECTIVE], Some(true));
    assert!(!state.users.contains_key(&SENDER));
    assert_eq!(
        handle(&raw, &selector, &mut state, true),
        Ok(HandlerResult::Forwarded(HandlerArgs::Borrowed(&raw[8..])))
    );
}
