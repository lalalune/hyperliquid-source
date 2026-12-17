//! Exercise the same monomorphizations against typed, independently built inputs.
use super::*;
use std::cell::RefCell;

#[derive(Default, Debug, PartialEq)]
struct Trace {
    feature: bool,
    queries: usize,
    ticks: u64,
    records: Vec<(u64, u64)>,
    amounts: Vec<u64>,
    fail: bool,
    literals: Vec<[u32; 3]>,
}
thread_local! { static TRACE: RefCell<Trace> = RefCell::default(); }
fn take() -> Trace {
    TRACE.take()
}
pub(super) fn feature(id: u32) -> bool {
    assert_eq!(id, 50);
    TRACE.with_borrow_mut(|t| {
        t.queries += 1;
        t.feature
    })
}
pub(super) fn read_clock(id: i32) -> Duration {
    assert_eq!(id, 1);
    TRACE.with_borrow_mut(|t| {
        t.ticks += 1;
        Duration::from_secs(t.ticks)
    })
}
pub(super) fn record(end: &Duration, start: &Duration) {
    TRACE.with_borrow_mut(|t| t.records.push((end.as_secs(), start.as_secs())))
}
pub(super) fn literal(data: &[u32; 3]) {
    TRACE.with_borrow_mut(|t| t.literals.push(*data))
}
pub(super) fn amount(value: u64) -> Check {
    TRACE.with_borrow_mut(|t| {
        t.amounts.push(value);
        if t.fail {
            Err(Error::Last)
        } else {
            Ok(())
        }
    })
}
fn state<const T: bool>() -> State<T> {
    State {
        pre: [0; 0x60],
        time: [1, 2, 3],
        pre2: [0; 0xb9a - 0x6c],
        mode: 0,
        pre3: [0; 5],
        b: [0; 0xd88 - 0xba0],
        d: [0; 0x3f08 - 0xd88],
        v: [0; 0x42ad - 0x3f08],
        enabled: true,
    }
}
fn nested(a: Act) -> Multi {
    Nested {
        prefix: [0; 3],
        inner: Box::new(a),
    }
}
fn opaque() -> P {
    std::array::from_fn(|i| std::cell::Cell::new(i as u64))
}
fn sample(i: u8) -> Act {
    use Action::*;
    match i {
        0 => Noop(()),
        1 => ApproveAgent3(opaque()),
        2 => BatchModify(Rows(vec![])),
        3 => Cancel(opaque()),
        4 => CancelByCloid(opaque()),
        5 => ClaimRewards(()),
        6 => CreateSubAccount(opaque()),
        7 => CreateVault(opaque()),
        8 => EvmRawTx(opaque()),
        9 => ForceIncreaseEpoch(opaque()),
        10 => Liquidate(opaque()),
        11 => LinkStakingUser(opaque()),
        12 => Modify(Modification {
            prefix: [0; 78],
            flag: true,
            tail: 0,
        }),
        13 => NetChildVaultPositions(opaque()),
        14 => Order(Rows(vec![])),
        15 => RegisterReferrer(opaque()),
        16 => RegisterValidator(opaque()),
        17 => CValidator(opaque()),
        18 => ScheduleCancel([1, 2]),
        19 => SetDisplayName(opaque()),
        20 => VoteGlobal(V::V133),
        21 => ValidatorL1Vote(opaque()),
        22 => ValidatorL1Stream([1, 2, 3]),
        23 => ValidatorL1Status(opaque()),
        24 => ValidatorL1UpdateReferenceOracle(opaque()),
        25 => SetGlobal(opaque()),
        26 => SetReferrer(opaque()),
        27 => SpotDeploy(opaque()),
        28 => SpotUser(0x44332211),
        29 => SpotSend(opaque()),
        30 => SignValidatorSetUpdate(opaque()),
        31 => SubAccountModify(opaque()),
        32 => SubAccountTransfer(opaque()),
        33 => SubAccountSpotTransfer(opaque()),
        34 => TokenDelegate(opaque()),
        35 => TwapCancel((2, 3)),
        36 => TwapOrder(TwapRequest {
            prefix: [0; 77],
            flag: false,
        }),
        37 => UpdateIsolatedMargin(opaque()),
        38 => TopUpStrictIsolatedMargin(opaque()),
        39 => UpdateUserLeverage(opaque()),
        40 => UsdSend(opaque()),
        41 => ValidatorSignWithdrawal(opaque()),
        42 => VaultDistribute(opaque()),
        43 => VaultModify([8; 22]),
        44 => VaultTransfer(opaque()),
        45 => VoteEthDeposit(opaque()),
        46 => VoteEthFinalizedValidatorSetUpdate(opaque()),
        47 => VoteEthFinalizedWithdrawal(opaque()),
        48 => Withdraw3(opaque()),
        49 => GovPropose(opaque()),
        50 => GovVote(opaque()),
        51 => UsdClassTransfer(opaque()),
        52 => MultiSig(nested(Noop(()))),
        53 => ConvertToMultiSigUser(opaque()),
        54 => ApproveBuilderFee(opaque()),
        55 => StartFeeTrial(opaque()),
        56 => SystemBole(opaque()),
        57 => SystemSpotSend(opaque()),
        58 => DeployerSendToEvmForFrozenUser(opaque()),
        59 => SystemUsdClassTransfer(opaque()),
        60 => CSigner(opaque()),
        61 => CWithdraw([1, 2, 3, 4, 5]),
        62 => CDeposit([1, 2, 3, 4, 6]),
        63 => CUserModify(opaque()),
        64 => ReassessFees(()),
        65 => EvmUserModify(6),
        66 => ReserveRequestWeight(opaque()),
        67 => FinalizeEvmContract(opaque()),
        68 => Hip3Deploy(opaque()),
        69 => SendAsset(opaque()),
        70 => SystemApproveBuilderFee(opaque()),
        71 => SystemSendAsset(opaque()),
        72 => AgentEnableDexAbstraction(()),
        73 => UserDexAbstraction(opaque()),
        74 => Bole(opaque()),
        75 => SendToEvmWithData(opaque()),
        76 => UserPortfolioMargin(opaque()),
        77 => UserSetAbstraction(opaque()),
        78 => AgentSetAbstraction(7),
        79 => UserOutcome(opaque()),
        80 => GossipPriorityBid(opaque()),
        81 => AgentSendAsset(opaque()),
        82 => Hip3LiquidatorTransfer(opaque()),
        83 => L1ValidatorVoteBridgeDeposit(opaque()),
        84 => AuthorizeAqav2Role(opaque()),
        85 => StakingLinkDisableTradingUser(opaque()),
        86 => VoteL1Hash(opaque()),
        87 => VoteAbciDigest(opaque()),
        88 => ActivateOutcomeDeployer(opaque()),
        89 => TrailingStopOrder(opaque()),
        90 => OutcomeDeploy(opaque()),
        91 => CDeposit2(8),
        _ => panic!(),
    }
}

const USER: Key = [0x73; 20];

#[test]
fn complete_tables_and_feature_mask() {
    let mut ctx = state::<false>();
    let mut other = state::<true>();
    for i in 0..92 {
        let m = nested(sample(i));
        assert_eq!(m.inner.index(), i);
        assert!(
            matches!(&central(&mut ctx,&USER,&m.inner), Ok(Resp::Other(a)) if *a == [u128::from(i);7])
        );
        let gated = matches!(i, 0 | 2 | 3 | 4 | 12 | 14);
        let trace = take();
        assert_eq!(trace.queries, usize::from(gated));
        assert_eq!(trace.ticks, if gated { 0 } else { 2 });
        for as_timed in [false, true] {
            let out = if as_timed {
                timed(&mut other, 0, i, &m.inner, &USER)
            } else {
                direct(&m, &USER, &mut ctx)
            };
            match i {
                0 | 5 | 16 | 17 | 41 | 43 | 47 | 52 | 61..=64 | 71 | 74 | 75 | 81 | 91 => {
                    assert!(matches!(out, Ok(Resp::Ok)), "{i}")
                }
                _ => assert!(
                    matches!(&out, Ok(Resp::Other(a)) if *a == [u128::from(i);7]),
                    "{i}"
                ),
            }
            let t = take();
            assert_eq!(t.queries, usize::from(gated || i == 52));
            assert_eq!(t.ticks, if gated { 0 } else { 2 });
            assert_eq!(
                t.amounts,
                match i {
                    61 => vec![5],
                    62 => vec![6],
                    91 => vec![8],
                    _ => vec![],
                }
            );
            assert_eq!(
                t.literals,
                if i == 64 {
                    vec![[0xf6401a, 0, 0]]
                } else {
                    vec![]
                }
            );
        }
    }
}

#[test]
fn withdrawal_cutoff_and_error_propagation() {
    let mut ctx = state::<false>();
    let mut other = state::<true>();
    let cutoff = 0x0ccc_cccc_cccc_cccc;
    for value in [0, cutoff - 1, cutoff, cutoff + 1, u64::MAX] {
        let m = nested(Action::CWithdraw([0, 1, 2, 3, value]));
        for as_timed in [false, true] {
            TRACE.with_borrow_mut(|t| t.fail = true);
            let out = if as_timed {
                timed(&mut other, 0, 61, &m.inner, &USER)
            } else {
                direct(&m, &USER, &mut ctx)
            };
            let t = take();
            if value < cutoff {
                assert!(matches!(out, Err(Error::Last)));
                assert_eq!(t.amounts, [value]);
            } else {
                assert!(matches!(&out, Err(Error::Amount(x)) if *x == value));
                assert!(t.amounts.is_empty());
            }
            assert_eq!(t.records, [(2, 1)]);
        }
    }
}

#[test]
fn mode_and_send_guards_are_independent() {
    let mut other = state::<true>();
    for mode in [0, 2, 3, 4, 255] {
        other.mode = mode;
        for i in [63, 64] {
            let out = timed(&mut other, 0, i, &sample(i), &USER);
            let t = take();
            if mode == 3 {
                assert!(matches!(out, Err(Error::Mode)));
                assert!(t.literals.is_empty());
            } else {
                assert!(matches!(out, Ok(Resp::Ok)));
                assert_eq!(t.literals.len(), usize::from(i == 64));
            }
        }
        other.enabled = false;
        assert!(matches!(
            timed(&mut other, 0, 75, &sample(75), &USER),
            Err(Error::Disabled)
        ));
        other.enabled = true;
        assert!(matches!(
            timed(&mut other, 0, 75, &sample(75), &USER),
            Ok(Resp::Ok)
        ));
    }
    take();
}

#[test]
fn nested_times_are_inner_first_and_force_is_local() {
    let a = Action::MultiSig(nested(Action::MultiSig(nested(sample(5)))));
    let mut ctx = state::<true>();
    assert!(matches!(timed(&mut ctx, 255, 52, &a, &USER), Ok(Resp::Ok)));
    let t = take();
    assert_eq!(t.queries, 1);
    assert_eq!(t.records, [(3, 2), (4, 1)]);
    TRACE.with_borrow_mut(|t| t.feature = true);
    // The supplied index affects only the outer feature query.
    assert!(matches!(timed(&mut ctx, 0, 2, &a, &USER), Ok(Resp::Ok)));
    let t = take();
    assert_eq!(t.queries, 1);
    assert_eq!(t.records, [(4, 3), (5, 2), (6, 1)]);
    let m = nested(a);
    assert!(matches!(
        direct(&m, &USER, &mut state::<false>()),
        Ok(Resp::Ok)
    ));
    assert_eq!(take().records, [(4, 3), (5, 2), (6, 1)]);
}

#[test]
fn low_vote_discriminants_select_the_same_arm() {
    let mut ctx = state::<false>();
    for vote in [V::V0([3; 29]), V::V1, V::V132, V::V133] {
        let a = Action::VoteGlobal(vote);
        assert_eq!(a.index(), 20);
        assert!(matches!(&central(&mut ctx,&USER,&a),Ok(Resp::Other(r)) if *r==[20;7]));
    }
}
