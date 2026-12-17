//! Input projections and error propagation at the #115 selector boundary.
use action_dispatch::{
    checks::{AdmissionKey, Selection},
    dispatch::{Action, Modification, Nested, OrderRow, Rows, TwapRequest},
    key_selector::{KeySelectors, Payload, SingleAsset},
};
use std::slice::Iter;

#[derive(Debug, PartialEq)]
enum Call {
    Payload(u8),
    One(u32),
    Orders(Vec<u8>),
}

struct Context(u64);

macro_rules! probe {
    ($($index:literal $method:ident($ty:ty)),+ $(,)?) => {
        $(fn $method(_: &$ty, context: &Self)->Result<Selection,Self::Error>{
            assert_eq!(context.0, 0x115);
            Err(Call::Payload($index))
        })+
    };
}
impl KeySelectors for Context {
    type Error = Call;
    fn asset(request: SingleAsset<'_, Self>) -> Result<Selection, Self::Error> {
        assert_eq!(request.context.0, 0x115);
        let mut iter = request.iter;
        let asset = iter.next().unwrap();
        assert_eq!(iter.next(), None);
        Err(Call::One(asset))
    }
    fn orders((rows, context): (Iter<'_, OrderRow>, &Self)) -> Result<Selection, Self::Error> {
        assert_eq!(context.0, 0x115);
        Err(Call::Orders(rows.map(|r| r.tail).collect()))
    }
    probe! {
        2 batch_modify(Rows<Modification>),
        3 cancel(Payload),
        4 cancel_by_cloid(Payload),
        7 create_vault(Payload),
        10 liquidate(Payload),
        13 net_child_vault_positions(Payload),
        29 spot_send(Payload),
        32 sub_account_transfer(Payload),
        42 vault_distribute(Payload),
        43 vault_modify([u8; 22]),
        44 vault_transfer(Payload),
        48 withdraw3(Payload),
        51 usd_class_transfer(Payload),
        57 system_spot_send(Payload),
        59 system_usd_class_transfer(Payload),
        62 cdeposit([u64; 5]),
        68 hip3_deploy(Payload),
        69 send_asset(Payload),
        71 system_send_asset(Payload),
        75 send_to_evm_with_data(Payload),
        79 user_outcome(Payload),
        81 agent_send_asset(Payload),
        82 hip3_liquidator_transfer(Payload),
        88 activate_outcome_deployer(Payload),
        90 outcome_deploy(Payload),
        91 cdeposit2(u64),

    }
}

type Selected = Action<Payload, ()>;
fn nested(inner: Selected) -> Selected {
    Action::MultiSig(Nested {
        prefix: [0; 3],
        inner: Box::new(inner),
    })
}
fn opaque() -> Payload {
    std::array::from_fn(|i| 0xff11_0000 + i as u32)
}
fn sample(i: u8) -> Selected {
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
            prefix: std::array::from_fn(|i| i as u8),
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
        20 => VoteGlobal(()),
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
            prefix: std::array::from_fn(|i| i as u8),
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
        52 => nested(Noop(())),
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

#[test]
fn all_selectors_and_nested_inputs() {
    let context = Context(0x115);
    for index in 0..92 {
        let expected = match index {
            2
            | 3
            | 4
            | 7
            | 10
            | 13
            | 29
            | 32
            | 42..=44
            | 48
            | 51
            | 57
            | 59
            | 62
            | 68
            | 69
            | 71
            | 75
            | 79
            | 81
            | 82
            | 88
            | 90
            | 91 => Err(Call::Payload(index)),
            12 => Err(Call::One(0x3b3a3938)),
            14 => Err(Call::Orders(vec![])),
            35 => Err(Call::One(3)),
            36 => Err(Call::One(0x4b4a4948)),
            37 => Err(Call::One(0xff11_0002)),
            38 => Err(Call::One(0xff11_0006)),
            39 => Err(Call::One(0xff11_0001)),
            40 => Ok(Selection::from([
                AdmissionKey::Dex(0),
                AdmissionKey::Token(0),
            ])),
            89 => Err(Call::One(0xff11_0014)),
            _ => Ok(Selection::new()),
        };
        let mut a = sample(index);
        assert_eq!(a.index(), index);
        for depth in 0..=2 {
            assert_eq!(
                a.select_keys(&context),
                expected,
                "index {index}, depth {depth}"
            );
            a = nested(a);
        }
    }
}

#[test]
fn projected_rows_and_unsigned_boundaries() {
    let context = Context(0x115);
    let rows = Rows(
        [255, 0, 1]
            .into_iter()
            .map(|tail| OrderRow {
                prefix: [0; 54],
                flag: false,
                tail,
            })
            .collect(),
    );
    let a = Selected::Order(rows);
    assert_eq!(a.select_keys(&context), Err(Call::Orders(vec![255, 0, 1])));
    for asset in [0, u32::MAX] {
        let a = Selected::TwapCancel((!0, asset));
        assert_eq!(a.select_keys(&context), Err(Call::One(asset)));
    }
}
