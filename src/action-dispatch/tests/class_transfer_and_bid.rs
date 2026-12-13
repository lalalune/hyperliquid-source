//! RE-010. #115 class-transfer handoff and GossipPriorityBid state transitions.
use action_dispatch::{
    accounts::AccountState,
    action_wire::Address,
    admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD as LIMIT,
    aliases::{AliasRow, AliasTable, Overrides},
    checks::TradingState,
    gossip_bid::Slot,
    selection::{
        ActionView, Admission, DispatchError, HandlerArgs, HandlerContext, HandlerResult,
        SelectorState,
    },
    set_referrer::Moment,
};
use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use std::collections::{BTreeMap, BTreeSet};
use DispatchError::{Overflow, Rejected, SubAccountNotRegistered, Truncated};

const USER: Address = [0x11; 20];
const EFFECTIVE: Address = [0x22; 20];
const CHILD: Address = [0xab; 20];

fn word(raw: &mut [u8], at: usize, value: u64) {
    raw[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn action(index: u64) -> [u8; 80] {
    let mut raw = [0; 80];
    word(&mut raw, 0, 0x86 + index);
    raw
}

type Result<'a> = std::result::Result<HandlerResult<HandlerArgs<'a>>, DispatchError>;

#[derive(Default)]
struct Fixture {
    accounts: AccountState,
    selector: SelectorState,
    ctx: HandlerContext,
    rows: Vec<AliasRow>,
}

impl Fixture {
    fn run<'a>(&mut self, raw: &'a [u8], fields: &'a [(usize, &'a [u8])]) -> Result<'a> {
        let mut state = TradingState::default();
        state.users.insert(EFFECTIVE, None);
        state.dexes.resize_with(1, Default::default);
        let mut gate = Admission {
            overrides: Overrides::Tree(&BTreeMap::from([(USER, EFFECTIVE), (CHILD, USER)])),
            aliases: AliasTable {
                rows: &self.rows,
                controls: &[],
                buckets: &[],
                seeds: [0; 2],
            },
            restricted: &BTreeSet::new(),
            selector: &self.selector,
            state: &mut state,
            accounts: &mut self.accounts,
        };
        gate.handle(
            ActionView {
                strings: fields,
                ..ActionView::inline(raw)
            },
            USER,
            &self.ctx,
            |_, _| panic!("unexpected lookup"),
            |call| {
                assert_eq!((call.original, call.effective), (USER, EFFECTIVE));
                call.arguments
            },
        )
    }

    fn transfer(&mut self, text: &str) -> std::result::Result<(Address, u64, u8), DispatchError> {
        let mut raw = action(51);
        word(&mut raw, 0x18, text.len() as u64);
        raw[0x48] = 1;
        match self.run(&raw, &[(8, text.as_bytes())])? {
            HandlerResult::Forwarded(HandlerArgs::UsdClassTransfer {
                account,
                amount,
                direction,
            }) => Ok((account, amount, direction)),
            _ => panic!("expected balance handoff"),
        }
    }

    fn bid(
        &mut self,
        index: u64,
        cap: Option<u64>,
        ip: &[u8],
    ) -> std::result::Result<(), DispatchError> {
        let mut raw = action(80);
        word(&mut raw, 8, cap.is_some() as u64);
        word(&mut raw, 16, cap.unwrap_or(u64::MAX));
        word(&mut raw, 0x28, ip.len() as u64);
        word(&mut raw, 0x30, index);
        assert_eq!(self.run(&raw, &[(0x18, ip)])?, HandlerResult::Success);
        Ok(())
    }

    fn open(&mut self) {
        self.ctx.now = Moment::new(719_163, 1, 500_000_000);
        self.accounts.gossip_slots = Some(vec![Slot {
            paid: None,
            bucket_millis: 1000,
            bucket_id: 1,
            start_price: 200,
            token: 0,
            floor: 20,
            ip: None,
        }]);
        self.accounts.rewards.spot.tokens.push(SpotTokenSpec {
            name: "USD".into(),
            sz_decimals: 2,
            wei_decimals: 6,
        });
    }

    fn slot(&mut self) -> &mut Slot {
        &mut self.accounts.gossip_slots.as_mut().unwrap()[0]
    }

    fn balance(&mut self) -> &mut SpotBalance {
        self.accounts
            .rewards
            .spot
            .user_states
            .entry(USER)
            .or_default()
            .entry(0)
            .or_default()
    }
}

#[test]
fn decimal_guard_order_and_round_half_even() {
    let mut f = Fixture::default();
    f.ctx.transfer_classes.insert(USER, 1);
    assert_eq!(f.transfer(""), Err(Rejected(0x146)));
    assert_eq!(f.transfer(&"x".repeat(101)), Err(Rejected(0x158)));
    assert_eq!(f.transfer(&"x".repeat(100)), Err(Rejected(0xb0)));
    assert_eq!(f.transfer("bad subaccount:bad"), Err(Rejected(0xbb)));
    assert_eq!(
        f.transfer("1 subaccount:subaccount:01"),
        Err(Rejected(0xbb))
    );
    assert_eq!(f.transfer("1 "), Err(Rejected(0xb0)));
    assert_eq!(f.transfer("0.0000005"), Ok((USER, 0, 0)));
    assert_eq!(f.transfer("1.0000015"), Ok((USER, 1_000_002, 0)));
}

#[test]
fn explicit_child_checks_indexed_owner_even_for_self_and_ignores_overrides() {
    let mut f = Fixture::default();
    let child = "2.5\u{2003}subaccount:0xabababababababababababababababababababab";
    assert_eq!(
        f.transfer(child),
        Err(SubAccountNotRegistered {
            caller: USER,
            account: CHILD
        })
    );
    assert_eq!(
        f.transfer("1subaccount:1111111111111111111111111111111111111111"),
        Err(SubAccountNotRegistered {
            caller: USER,
            account: USER
        })
    );
    f.rows.push(AliasRow {
        hash: 0,
        key: CHILD,
        target: USER,
    });
    f.ctx.transfer_classes.insert(CHILD, 4);
    f.selector.sends_disabled = true;
    assert_eq!(f.transfer(child), Err(Rejected(0x185)));
    f.ctx.flag_7b8 = true;
    assert_eq!(f.transfer(child), Err(Rejected(0x108)));
    f.selector.sends_disabled = false;
    assert_eq!(f.transfer(child), Ok((CHILD, 2_500_000, 0)));
}

#[test]
fn system_checks_unsigned_limit_and_original_class_before_direction() {
    let mut f = Fixture::default();
    let mut raw = action(59);
    word(&mut raw, 8, LIMIT);
    assert_eq!(f.run(&raw[..16], &[]), Err(Overflow(LIMIT)));
    word(&mut raw, 8, LIMIT - 1);
    f.ctx.transfer_classes.insert(USER, 3);
    assert_eq!(f.run(&raw[..16], &[]), Err(Rejected(0x185)));
    f.ctx.flag_7b9 = true;
    assert_eq!(f.run(&raw[..16], &[]), Err(Truncated));
    assert_eq!(
        f.run(&raw, &[]),
        Ok(HandlerResult::Forwarded(HandlerArgs::UsdClassTransfer {
            account: USER,
            amount: LIMIT - 1,
            direction: 1
        }))
    );
}

const IP: &[u8] = b"1.2.3.255";

#[test]
fn bid_numeric_errors_precede_full_ipv4_parse_and_storage_checks() {
    let mut f = Fixture::default();
    assert_eq!(f.run(&action(80)[..55], &[]), Err(Truncated));
    assert_eq!(f.bid(LIMIT, Some(LIMIT), b""), Err(Overflow(LIMIT)));
    assert_eq!(f.bid(0, Some(LIMIT), b""), Err(Overflow(1)));
    assert_eq!(f.bid(0, None, b"255.255.255.255x"), Err(Rejected(0x158)));
    for s in ["", "01.2.3.4", "1.2.3.256", "1.2.3.4a", "1.2.3", "::1"] {
        assert_eq!(f.bid(0, None, s.as_bytes()), Err(Rejected(0xbe)));
    }
    assert_eq!(f.bid(0, None, b"255.255.255.255"), Err(Rejected(0x197)));
    f.open();
    assert_eq!(f.bid(1, None, IP), Err(Rejected(0x198)));
}

#[test]
fn bid_clock_price_cap_and_reservation_failures_leave_slot_unpaid() {
    let mut f = Fixture::default();
    f.open();
    f.ctx.now = Moment::new(719_163, 0, 999_999_999);
    f.slot().floor = 201;
    assert_eq!(f.bid(0, Some(0), IP), Err(Rejected(0x18d)));
    f.ctx.now = Moment::new(719_163, 1, 0);
    assert_eq!(f.bid(0, Some(0), IP), Err(Rejected(0xc4)));
    f.slot().floor = 20;
    assert_eq!(
        f.bid(0, Some(199), IP),
        Err(DispatchError::GasAboveMaximum {
            price: 200,
            token: 0
        })
    );
    assert_eq!(
        f.bid(0, Some(200), IP),
        Err(DispatchError::InsufficientGas {
            price: 200,
            token: 0
        })
    );
    assert!(f.accounts.rewards.spot.user_states.is_empty());
    for (total, hold) in [(204, 5), (u64::MAX, u64::MAX)] {
        *f.balance() = SpotBalance {
            total,
            hold,
            entry_ntl: 42,
        };
        let before = *f.balance();
        assert_eq!(
            f.bid(0, None, IP),
            Err(DispatchError::InsufficientGas {
                price: 200,
                token: 0
            })
        );
        assert_eq!(*f.balance(), before);
    }
    assert_eq!((f.slot().paid, f.slot().ip), (None, None));
    assert!(f.accounts.rewards.spot.token_fees_collected.is_empty());
}

#[test]
fn successful_bid_debits_original_once_keeps_hold_and_saturates_fees() {
    let mut f = Fixture::default();
    f.open();
    *f.balance() = SpotBalance {
        total: 115,
        hold: 5,
        entry_ntl: 42,
    };
    f.accounts
        .rewards
        .spot
        .token_fees_collected
        .insert(0, u64::MAX - 100);
    assert_eq!(f.bid(0, Some(110), IP), Ok(()));
    assert_eq!(f.slot().paid, Some(110));
    assert_eq!(f.slot().ip, Some([1, 2, 3, 255].into()));
    assert_eq!(f.accounts.rewards.spot.token_fees_collected[&0], u64::MAX);
    f.ctx.now = None;
    assert_eq!(f.bid(0, None, b"4.3.2.1"), Err(Rejected(0x18c)));
    assert_eq!(f.slot().ip, Some([1, 2, 3, 255].into()));
    assert_eq!(
        *f.balance(),
        SpotBalance {
            total: 5,
            hold: 5,
            entry_ntl: 42
        }
    );
}

#[test]
fn millisecond_rounding_crosses_a_second_with_subsecond_borrow() {
    let mut f = Fixture::default();
    f.open();
    f.slot().bucket_millis = 1500;
    f.slot().start_price = 1500;
    f.slot().floor = 0;
    f.ctx.now = Moment::new(719_163, 2, 500_000);
    f.balance().total = 1500;
    let expected = Slot {
        paid: Some(1000),
        ip: Some([1, 2, 3, 255].into()),
        ..f.slot().clone()
    };
    // 500.5 ms is immediately below the half boundary in this binary64 path.
    assert_eq!(f.bid(0, None, IP), Ok(()));
    assert_eq!(*f.slot(), expected);
}

#[test]
fn free_bid_still_checks_token_and_consumes_slot() {
    let mut f = Fixture::default();
    f.open();
    f.ctx.now = Moment::new(719_163, 2, 0);
    f.slot().floor = 0;
    f.slot().token = 1;
    assert_eq!(f.bid(0, Some(0), IP), Err(Rejected(0x18f)));
    f.slot().token = 0;
    assert_eq!(f.bid(0, Some(0), IP), Ok(()));
    assert_eq!(f.slot().paid, Some(0));
    assert_eq!(f.accounts.rewards.spot.token_fees_collected[&0], 0);
    assert_eq!(
        f.accounts.rewards.spot.user_states[&USER][&0],
        SpotBalance::default()
    );
}

#[test]
fn both_transfer_wrappers_match_interpreted_checks_and_balance_inputs() {
    let cases = include_str!(
        "../../../research/work-items/RE-010-node115-dispatch-integration/transfers.tsv"
    );
    for row in cases.lines() {
        let fields: Vec<_> = row.split('\t').collect();
        let value = |n: usize| fields[n].parse::<u64>().unwrap();
        let (kind, class, flags) = (value(0), value(1) as u8, value(2));
        let mut f = Fixture::default();
        f.ctx.flag_7b8 = flags & 1 != 0;
        f.ctx.flag_7b9 = flags & 2 != 0;
        f.selector.sends_disabled = flags & 4 != 0;
        f.ctx
            .transfer_classes
            .extend([(USER, class), (CHILD, class)]);
        if matches!(kind, 1 | 3 | 4) {
            f.rows.push(AliasRow {
                hash: 0,
                key: if kind == 3 { EFFECTIVE } else { CHILD },
                target: if kind == 4 { EFFECTIVE } else { USER },
            });
        }
        let text = match kind {
            0 => "2.5",
            5 => "2.5 subaccount:1111111111111111111111111111111111111111",
            _ => "2.5 subaccount:abababababababababababababababababababab",
        };
        let mut raw = action(if kind < 6 { 51 } else { 59 });
        let direction = (flags >> 3) as u8;
        if kind < 6 {
            word(&mut raw, 0x18, text.len() as u64);
            raw[0x48] = direction;
        } else {
            word(&mut raw, 8, [0, LIMIT - 1, LIMIT][kind as usize - 6]);
            raw[0x10] = direction;
        }
        let result = match value(3) {
            0 => {
                let account = std::array::from_fn(|i| {
                    u8::from_str_radix(&fields[4][2 * i..2 * i + 2], 16).unwrap()
                });
                Ok(HandlerResult::Forwarded(HandlerArgs::UsdClassTransfer {
                    account,
                    amount: value(5),
                    direction: value(6) as u8,
                }))
            }
            0xeb => Err(SubAccountNotRegistered {
                caller: USER,
                account: if kind == 5 { USER } else { CHILD },
            }),
            0x154 => Err(Overflow(LIMIT)),
            code => Err(Rejected(code as u16)),
        };
        assert_eq!(f.run(&raw, &[(8, text.as_bytes())]), result, "{row}");
    }
}
