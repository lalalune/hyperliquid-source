//! RE-010 arm 82. Fee and balance effects are beyond the call at 0x2c6772b.
use action_dispatch::{
    aliases::{AliasTable, Overrides},
    checks::{DexState, TradingState},
    selection::{
        ActionView, Admission, DispatchError, HandlerArgs, HandlerContext, HandlerResult,
        SelectorState,
    },
};
use std::collections::{BTreeMap, BTreeSet};
use DispatchError::{Overflow, Rejected, Truncated};

const SENDER: [u8; 20] = [0x75; 20];
const ALIAS: [u8; 20] = [0x23; 20];
const STEP: u64 = 1_000_000_000;
const LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;

fn request(name: &str, ntl: u64, deposit: bool) -> [u8; 41] {
    let mut bytes = [0; 41];
    bytes[..8].copy_from_slice(&0xd8_u64.to_le_bytes());
    bytes[24..32].copy_from_slice(&(name.len() as u64).to_le_bytes());
    bytes[32..40].copy_from_slice(&ntl.to_le_bytes());
    bytes[40] = u8::from(deposit);
    bytes
}

fn state() -> TradingState {
    let mut state = TradingState::default();
    state.dexes.push(DexState::default());
    state.dexes.push(DexState {
        name: Some(b"spot".to_vec()),
        ..Default::default()
    });
    state.users.insert(ALIAS, None);
    state
}

#[derive(Debug, PartialEq, Eq)]
struct Capture {
    dex: usize,
    name: String,
    ntl: u64,
    is_deposit: bool,
    mode: u64,
}

fn handle(
    state: &mut TradingState,
    bytes: &[u8],
    name: &str,
    restricted: bool,
) -> Result<HandlerResult<Capture>, DispatchError> {
    let strings = [(8, name.as_bytes())];
    let blocked = BTreeSet::from([ALIAS]);
    let empty = BTreeSet::new();
    let mut admission = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(SENDER, ALIAS)])),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        state,
        restricted: if restricted { &blocked } else { &empty },
        accounts: &mut Default::default(),
        selector: &SelectorState::default(),
    };
    admission.handle(
        ActionView {
            strings: &strings,
            ..ActionView::inline(bytes)
        },
        SENDER,
        &HandlerContext::default(),
        |_, _| panic!("unexpected lookup"),
        |call| {
            assert_eq!((call.original, call.effective), (SENDER, ALIAS));
            assert_eq!(call.arm.index, 82);
            let HandlerArgs::Hip3LiquidatorTransfer {
                dex,
                name,
                ntl,
                is_deposit,
                mode,
            } = call.arguments
            else {
                panic!("wrong delegation")
            };
            Capture {
                dex,
                name,
                ntl,
                is_deposit,
                mode,
            }
        },
    )
}

#[test]
fn rejects_zero_before_the_exchange_call() {
    let input = request("spot", 0, true);
    assert_eq!(
        handle(&mut state(), &input, "spot", false),
        Err(Rejected(0x30))
    );
}

#[test]
fn amount_guard_preserves_order_and_payload() {
    for deposit in [false, true] {
        for (value, error) in [
            (0, Rejected(if deposit { 0x30 } else { 0x31 })),
            (1, Rejected(0x19b)),
            (STEP - 1, Rejected(0x19b)),
            (STEP + 1, Rejected(0x19b)),
            (LIMIT - 1, Rejected(0x19b)),
            (LIMIT, Overflow(LIMIT)),
            (u64::MAX, Overflow(u64::MAX)),
        ] {
            let input = request("spot", value, deposit);
            let mut s = state();
            assert_eq!(handle(&mut s, &input, "spot", false), Err(error));
            assert_eq!(s.users[&ALIAS], Some(true));
        }
    }
}

#[test]
fn approval_and_lookup_precede_amount_but_root_rejection_follows_it() {
    let mut s = state();
    s.dexes[1].approvals = Some(BTreeMap::new());
    for (name, amount, restricted, error) in [
        ("spot", 0, true, Rejected(0x120)),
        ("spot", 0, false, Rejected(0x19d)),
        ("other", LIMIT, false, Rejected(0x156)),
        ("", 0, false, Rejected(0x31)),
        ("", 1, false, Rejected(0x19b)),
        ("", STEP, false, Rejected(0x156)),
    ] {
        let input = request(name, amount, false);
        assert_eq!(handle(&mut s, &input, name, restricted), Err(error));
    }
    s.dexes[0].name = Some(b"root".to_vec());
    assert_eq!(
        handle(&mut s, &request("root", STEP, true), "root", false),
        Err(Rejected(0x156))
    );
}

#[test]
fn exact_multiples_reach_the_non_root_dex_in_both_directions() {
    for deposit in [false, true] {
        for ntl in [STEP, 9 * STEP, (LIMIT - 1) / STEP * STEP] {
            let input = request("spot", ntl, deposit);
            let mut name = String::from("spot");
            let result = handle(&mut state(), &input, &name, false);
            name.clear();
            assert_eq!(
                result,
                Ok(HandlerResult::Forwarded(Capture {
                    dex: 1,
                    name: String::from("spot"),
                    ntl,
                    is_deposit: deposit,
                    mode: 2
                }))
            );
        }
    }
}

#[test]
fn name_limit_counts_utf8_bytes_and_direction_must_be_present() {
    let mut s = state();
    let mut name = "é".repeat(50);
    s.dexes[1].name = Some(name.as_bytes().to_vec());
    let input = request(&name, STEP, false);
    assert!(matches!(
        handle(&mut s, &input, &name, false),
        Ok(HandlerResult::Forwarded(_))
    ));
    assert_eq!(handle(&mut s, &input[..40], &name, false), Err(Truncated));
    assert_eq!(
        handle(&mut s, &input, "short", false),
        Err(DispatchError::InvalidReference(8))
    );
    name.push('!');
    let input = request(&name, STEP, false);
    assert_eq!(handle(&mut s, &input, &name, false), Err(Rejected(0x158)));
}
