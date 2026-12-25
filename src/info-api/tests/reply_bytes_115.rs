//! RE-015 #3921: complete reply bodies of node #115 against the info-api writers.
//!
//! `replies.tsv` holds the status, Content-Type and body that the #115 reply
//! selector `0x2f00c30` produces for 293 replies over all 55 arms, interpreted from
//! the pinned ELF by
//! `research/work-items/RE-015-i3921-info-reply-bytes-115/verify.py`. Every
//! function below the selector ran from #115 bytes, including the f64 text
//! helper `0x44a61d0` and serde_json's string escaper `0x2ecabd0`; only the
//! allocator and libc memory calls were served. Each row is rebuilt here from
//! the same input and written by the crate's writer for that reply.
use info_api::response::extended::{
    all_borrow_lend_reserve_states_json, delegations_json, deploy_auction_status_json,
    multisig_signers_json, user_vault_equities_json, votes_json, BorrowLendAmount,
    BorrowLendHealth, BorrowLendTokenState, BorrowLendUserStateSnapshot, DelegationEntry,
    DeployAuctionStatusSnapshot, GovernanceVoteEntry, perp_dex_limits_json, MarginTableSnapshot,
    MarginTierEntry, MultiSigSignersSnapshot, OutcomeDeployerLimitsSnapshot, PerpDexLimitsSnapshot,
    PerpDexStatusSnapshot, validator_l1_votes_json, ValidatorL1VoteAction, ValidatorL1VoteEntry,
    UserRateLimitSnapshot, UserVaultEquityEntry, VoteChoice, perp_categories_json,
    perps_at_open_interest_cap_json, UserRoleReply, annotation_opt_json,
    borrow_lend_reserve_state_json, AssetAnnotationSnapshot, BorrowLendReserveStateSnapshot,
    OutcomeTemplateEntry, OutcomeTemplateHint, OutcomeTemplateRole, Aqav2InterestEntry,
    GossipPriorityAuctionStatusSnapshot, OutcomeSideSpec, SettledOutcomeQuestionId,
    SettledOutcomeQuestionRef, SettledOutcomeSnapshot, SettledOutcomeSpec, SettledQuestionSnapshot,
    SpotDeployStateSnapshot, SpotDeployTokenState, settled_outcome_json, settled_question_json,
    frontend_open_orders_json, open_orders_json, FrontendOpenOrderSnapshot, OpenOrderSnapshot,
    OrderSide, OrderTif,
    exchange_status_json, perp_dexs_json, ExchangeStatusSnapshot, Hip3StarSubDeployerVariant,
    PerpDexSnapshot, SubDeployerVariant,
    extra_agents_json, leading_vaults_json, outcome_meta_json, user_star_state_json,
    perp_concise_annotations_json, token_concise_annotations_json,
    ExtraAgentEntry, LeadingVaultEntry, OutcomeDeployerEntry, OutcomeMetaSnapshot,
    OutcomeQuestionEntry, OutcomeSpecEntry, OutcomeSubDeployerVariant, UserStarDexState,
    UserStarStateSnapshot,
    clearinghouse_state_json, clearinghouse_state_wire_json, spot_clearinghouse_state_wire_json,
    sub_accounts2_json, sub_accounts_json, ActiveAssetDataSnapshot, ActiveLeverage,
    AssetPositionSnapshot, ClearinghouseStateReply, DailyUserVlmEntry, FeeScheduleSnapshot,
    FeeTrialSnapshot, MarginSummaryReply, MmFeeTier, SpotStateWireReply, StakingDiscountTier,
    StakingLinkStatus, SubAccount2Entry, SubAccountAbstraction, SubAccountEntry, UserFeesSnapshot,
    VipFeeTier,
};
use info_api::handler::{
    all_perp_metas_json, approved_builders_response, perp_meta_json, perp_meta_snapshot_json,
    AbstractionState, ExtraAgentSnapshot, InfoApiServer, InfoStateSnapshot,
    PerpClearinghouseSummary, PerpGrowthMode, PerpMarginMode, PerpMetaEntry, PerpMetaSnapshot,
    UserAbstraction, VaultSnapshot,
};
use info_api::position::PositionValues;
use info_api::response::spot::{BalanceReply, EvmEscrowReply, SpotStateReply};
use info_api::response::spot_meta::{
    EvmContract, SpotMarketSnapshot, SpotMetaSnapshot, SpotTokenDebugDetails, SpotTokenSnapshot,
};
use info_api::response::vault_summaries::{
    write_vault_summaries, VaultRelationship, VaultSummary, VaultSummaryCache,
};
use info_api::response::web_data::{
    PerpAssetCtx, SpotAssetCtx, TwapStateReply, TwapTrigger, WebData2Reply, WebData3PerpDexState,
    WebData3Reply, WebData3UserState,
};
use info_api::response::{
    max_market_order_ntls_rows_json, wire_amount, DelegatorSummary, WireDateTime,
};
use global_constants::ChainName;
use std::net::{IpAddr, Ipv4Addr};

const REPLIES: &str =
    include_str!("../../../research/work-items/RE-015-i3921-info-reply-bytes-115/replies.tsv");

/// One value of the packet's input notation: `[..]` list, `f<16 hex>` f64
/// bits, `h<hex>` bytes, `a<hex>` address or id, `-` none, else a signed or unsigned integer.
#[derive(Clone, Debug)]
enum V {
    List(Vec<V>),
    F(f64),
    Bytes(Vec<u8>),
    Addr(Vec<u8>),
    None,
    I(i64),
    U(u64),
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn parse(s: &str, i: &mut usize) -> V {
    let b = s.as_bytes();
    if b[*i] == b'[' {
        *i += 1;
        let mut items = Vec::new();
        while b[*i] != b']' {
            items.push(parse(s, i));
            if b[*i] == b',' {
                *i += 1;
            }
        }
        *i += 1;
        return V::List(items);
    }
    let start = *i;
    while *i < b.len() && b[*i] != b',' && b[*i] != b']' {
        *i += 1;
    }
    let tok = &s[start..*i];
    match tok.as_bytes()[0] {
        b'f' => V::F(f64::from_bits(u64::from_str_radix(&tok[1..], 16).unwrap())),
        b'h' => V::Bytes(hex(&tok[1..])),
        b'a' => V::Addr(hex(&tok[1..])),
        b'-' if tok.len() == 1 => V::None,
        b'-' => V::I(tok.parse().unwrap()),
        _ => V::U(tok.parse().unwrap()),
    }
}

impl V {
    fn list(&self) -> &[V] {
        match self {
            V::List(v) => v,
            other => panic!("not a list: {other:?}"),
        }
    }
    fn f(&self) -> f64 {
        match self {
            V::F(v) => *v,
            other => panic!("not f64: {other:?}"),
        }
    }
    fn u(&self) -> u64 {
        match self {
            V::U(v) => *v,
            other => panic!("not u64: {other:?}"),
        }
    }
    fn i(&self) -> i64 {
        match self {
            V::I(v) => *v,
            V::U(v) => i64::try_from(*v).unwrap(),
            other => panic!("not i64: {other:?}"),
        }
    }
    fn opt_f(&self) -> Option<f64> {
        match self {
            V::None => None,
            v => Some(v.f()),
        }
    }
}

/// Delegation and vault-equity rows share one input shape: amount, timestamp, address.
fn amount_rows(v: &V) -> Vec<(f64, u64, [u8; 20])> {
    v.list()
        .iter()
        .map(|row| {
            let r = row.list();
            let V::Addr(a) = &r[2] else { panic!("address") };
            (r[0].f(), r[1].u(), a.as_slice().try_into().unwrap())
        })
        .collect()
}

fn auction(v: &V) -> Option<DeployAuctionStatusSnapshot> {
    match v {
        V::None => None,
        V::List(r) => Some(DeployAuctionStatusSnapshot {
            start_time_seconds: r[0].u(),
            duration_seconds: r[1].u(),
            start_gas: wire_amount(r[2].f()),
            current_gas: r[3].opt_f().map(wire_amount),
            end_gas: r[4].opt_f().map(wire_amount),
        }),
        other => panic!("auction {other:?}"),
    }
}

fn addr20(v: &V) -> [u8; 20] {
    let V::Addr(a) = v else { panic!("address {v:?}") };
    a.as_slice().try_into().unwrap()
}

fn text(v: &V) -> String {
    let V::Bytes(b) = v else { panic!("text {v:?}") };
    String::from_utf8(b.clone()).unwrap()
}

/// Action input: jump-table entry of 0x2ee2f60, then the fields in the order
/// the packet's builder lays them out.
fn vote_action(v: &V) -> ValidatorL1VoteAction {
    let f = v.list();
    let flag = |x: &V| x.u() != 0;
    match f[0].u() {
        0 => ValidatorL1VoteAction::D(text(&f[1])),
        1 => ValidatorL1VoteAction::QuarantineUser(addr20(&f[1]), flag(&f[2])),
        2 => ValidatorL1VoteAction::CanonicalTokenDeployer(text(&f[1]), addr20(&f[2])),
        3 => ValidatorL1VoteAction::DisablePerpDex(text(&f[1]), flag(&f[2])),
        4 => ValidatorL1VoteAction::AllowHip3GrowthMode(text(&f[1]), flag(&f[2])),
        6 => ValidatorL1VoteAction::ModifyAqav2 {
            token: f[1].u(),
            technical_staker: addr20(&f[2]),
            treasury_staker: addr20(&f[3]),
            treasury_evm_address: addr20(&f[4]),
            evm_rebalance_contract: addr20(&f[5]),
        },
        other => panic!("action entry {other}"),
    }
}

fn outcome_template(row: &V) -> OutcomeTemplateEntry {
    use OutcomeTemplateHint as Hint;
    let [id, role, name, description, _map_shape, pairs] = row.list() else {
        panic!("template {row:?}")
    };
    let role = match role.list() {
        [V::U(0), a, b] => OutcomeTemplateRole::StandaloneOutcome {
            side_names: [text(a), text(b)],
        },
        [V::U(1)] => OutcomeTemplateRole::Question,
        [V::U(2), parent] => OutcomeTemplateRole::QuestionOutcome {
            parent: text(parent),
        },
        other => panic!("template role {other:?}"),
    };
    // The input lists the pairs in iteration order for both map shapes.
    let keywords = pairs
        .list()
        .iter()
        .map(|pair| {
            let [key, hint] = pair.list() else {
                panic!("keyword {pair:?}")
            };
            let hint = match hint.u() {
                0 => Hint::DateTime,
                1 => Hint::Date,
                2 => Hint::String,
                3 => Hint::ShortString,
                4 => Hint::HlPerp,
                5 => Hint::UInt,
                6 => Hint::UDecimal,
                other => panic!("keyword hint {other}"),
            };
            (text(key), hint)
        })
        .collect();
    OutcomeTemplateEntry {
        id: text(id),
        role,
        name: text(name),
        description: text(description),
        keywords,
    }
}

fn spot_deploy_token(row: &V) -> SpotDeployTokenState {
    let [token, name, sz, wei, full, share, spots, maximum, genesis, total, users, existing, blacklist] =
        row.list()
    else {
        panic!("spot deployment row {row:?}")
    };
    SpotDeployTokenState {
        token: token.u(),
        spec_name: text(name),
        sz_decimals: u8::try_from(sz.u()).unwrap(),
        wei_decimals: u8::try_from(wei.u()).unwrap(),
        full_name: match full {
            V::None => None,
            v => Some(text(v)),
        },
        deployer_trading_fee_share: wire_amount(share.f()),
        spots: spots.list().iter().map(V::u).collect(),
        max_supply: maximum.opt_f().map(wire_amount),
        hyperliquidity_genesis_balance: wire_amount(genesis.f()),
        total_genesis_balance_wei: text(total),
        user_genesis_balances: users
            .list()
            .iter()
            .map(|p| (addr20(&p.list()[0]), wire_amount(p.list()[1].f())))
            .collect(),
        existing_token_genesis_balances: existing
            .list()
            .iter()
            .map(|p| (p.list()[0].u(), wire_amount(p.list()[1].f())))
            .collect(),
        blacklist_users: blacklist.list().iter().map(addr20).collect(),
    }
}

fn interest_entry(row: &V) -> Aqav2InterestEntry {
    let [date, supply, rate, interest, active] = row.list() else {
        panic!("interest row {row:?}")
    };
    let [year, month, day] = date.list() else {
        panic!("calendar date {date:?}")
    };
    Aqav2InterestEntry {
        date: format!("{:04}-{:02}-{:02}", year.u(), month.u(), day.u()),
        usdc_supply: wire_amount(supply.f()),
        effective_rate: wire_amount(rate.f()),
        interest: wire_amount(interest.f()),
        active: active.u() != 0,
    }
}

fn ipv4_slot(v: &V) -> Option<Ipv4Addr> {
    match v {
        V::None => None,
        V::List(o) => {
            let [a, b, c, d] = o.as_slice() else {
                panic!("ipv4 {v:?}")
            };
            Some(Ipv4Addr::new(
                u8::try_from(a.u()).unwrap(),
                u8::try_from(b.u()).unwrap(),
                u8::try_from(c.u()).unwrap(),
                u8::try_from(d.u()).unwrap(),
            ))
        }
        other => panic!("ipv4 slot {other:?}"),
    }
}

fn settled_outcome_snapshot(v: &V) -> SettledOutcomeSnapshot {
    let [spec, settle_fraction, details, qref] = v.list() else {
        panic!("settledOutcome {v:?}")
    };
    let [outcome, name, description, sides, quote_token, venue, deployer_fee_scale] = spec.list()
    else {
        panic!("settledOutcome spec {spec:?}")
    };
    let [side0, side1] = sides.list() else {
        panic!("settledOutcome sides {sides:?}")
    };
    let question = match qref {
        V::None => None,
        V::List(q) => {
            let [qtag, qid, qname, qdesc] = q.as_slice() else {
                panic!("settledOutcome question {qref:?}")
            };
            let id = match qtag.u() {
                0 => SettledOutcomeQuestionId::Active(qid.u()),
                1 => SettledOutcomeQuestionId::Settled(qid.u()),
                other => panic!("settledOutcome question tag {other}"),
            };
            Some(SettledOutcomeQuestionRef {
                question: id,
                name: text(qname),
                description: text(qdesc),
            })
        }
        other => panic!("settledOutcome question {other:?}"),
    };
    SettledOutcomeSnapshot {
        spec: SettledOutcomeSpec {
            outcome: outcome.u(),
            name: text(name),
            description: text(description),
            side_specs: [
                OutcomeSideSpec { name: text(side0) },
                OutcomeSideSpec { name: text(side1) },
            ],
            quote_token: text(quote_token),
            venue: match venue {
                V::None => None,
                v => Some(text(v)),
            },
            deployer_fee_scale: deployer_fee_scale.f(),
        },
        settle_fraction: settle_fraction.f(),
        details: text(details),
        question,
    }
}

fn rust_body(kind: &str, input: &V) -> String {
    let a = || input.list();
    match kind {
        "maxBuilderFee" => a()[0].u().to_string(),
        "perpDexStatus" => PerpDexStatusSnapshot {
            total_net_deposit: wire_amount(a()[0].f()),
        }
        .to_json(),
        "outcomeDeployerLimits" => OutcomeDeployerLimitsSnapshot {
            n_daily_outcomes_remaining: a()[0].u(),
            n_active_outcomes_remaining: a()[1].u(),
        }
        .to_json(),
        "userRateLimit" => UserRateLimitSnapshot {
            cum_vlm: wire_amount(a()[0].f()),
            n_requests_used: a()[1].u(),
            n_requests_cap: a()[2].u(),
            n_requests_surplus: a()[3].u(),
        }
        .to_json(),
        "delegatorSummary" => {
            let mut out = Vec::new();
            DelegatorSummary {
                delegated: a()[0].f(),
                undelegated: a()[1].f(),
                total_pending_withdrawal: a()[2].f(),
                n_pending_withdrawals: a()[3].u(),
            }
            .write_json(&mut out)
            .unwrap();
            String::from_utf8(out).unwrap()
        }
        "marginTable" => {
            let V::Bytes(desc) = &a()[0] else {
                panic!("description")
            };
            MarginTableSnapshot {
                description: String::from_utf8(desc.clone()).unwrap(),
                margin_tiers: a()[1]
                    .list()
                    .iter()
                    .map(|t| MarginTierEntry {
                        lower_bound: wire_amount(t.list()[0].f()),
                        max_leverage: u8::try_from(t.list()[1].u()).unwrap(),
                    })
                    .collect(),
            }
            .to_json()
        }
        "spotPairDeployAuctionStatus" | "perpDeployAuctionStatus" => {
            deploy_auction_status_json(auction(input).as_ref())
        }
        "delegations" => delegations_json(
            &amount_rows(input)
                .into_iter()
                .map(|(amount, ts, validator)| DelegationEntry {
                    validator,
                    amount: wire_amount(amount),
                    locked_until_timestamp: ts,
                })
                .collect::<Vec<_>>(),
        ),
        "userToMultiSigSigners" => match input {
            V::None => multisig_signers_json(None),
            V::List(r) => multisig_signers_json(Some(&MultiSigSignersSnapshot {
                authorized_users: r[0]
                    .list()
                    .iter()
                    .map(|u| {
                        let V::Addr(a) = u else { panic!("signer") };
                        <[u8; 20]>::try_from(a.as_slice()).unwrap()
                    })
                    .collect(),
                threshold: r[1].u(),
            })),
            other => panic!("signers {other:?}"),
        },
        "votes" => votes_json(
            &input
                .list()
                .iter()
                .map(|row| {
                    let r = row.list();
                    let V::Addr(id) = &r[0] else {
                        panic!("vote id")
                    };
                    GovernanceVoteEntry {
                        id: id.as_slice().try_into().unwrap(),
                        // The choice byte as the node's writer 0x2ec27c0 names it.
                        choice: [VoteChoice::Yes, VoteChoice::No, VoteChoice::Abstain]
                            [r[1].u() as usize],
                        amount: r[2].u(),
                    }
                })
                .collect::<Vec<_>>(),
        ),
        "userVaultEquities" => user_vault_equities_json(
            &amount_rows(input)
                .into_iter()
                .map(|(equity, ts, vault_address)| UserVaultEquityEntry {
                    vault_address,
                    equity: wire_amount(equity),
                    locked_until_timestamp: ts,
                })
                .collect::<Vec<_>>(),
        ),
        "perpDexLimits" => match input {
            V::None => perp_dex_limits_json(None),
            V::List(r) => perp_dex_limits_json(Some(&PerpDexLimitsSnapshot {
                total_oi_cap: wire_amount(r[0].f()),
                oi_sz_cap_per_perp: wire_amount(r[1].f()),
                max_transfer_ntl: wire_amount(r[2].f()),
                // r[3] is the node container (tree or ring); r[4] lists the pairs in the
                // order #115 iterates it (key order for the tree, head first for the ring).
                coin_to_oi_cap: r[4]
                    .list()
                    .iter()
                    .map(|pair| {
                        let p = pair.list();
                        let V::Bytes(coin) = &p[0] else {
                            panic!("coin")
                        };
                        (String::from_utf8(coin.clone()).unwrap(), wire_amount(p[1].f()))
                    })
                    .collect(),
            })),
            other => panic!("limits {other:?}"),
        },
        "validatorL1Votes" => validator_l1_votes_json(
            &input
                .list()
                .iter()
                .map(|row| {
                    let r = row.list();
                    ValidatorL1VoteEntry {
                        votes: match &r[0] {
                            V::None => None,
                            voters => Some(voters.list().iter().map(addr20).collect()),
                        },
                        action: vote_action(&r[1]),
                        expire_time: r[2].u(),
                        quorum_reached: r[3].u() != 0,
                    }
                })
                .collect::<Vec<_>>(),
        ),
        // The unit reply: the arm's constructor 0x2efb430 stores the four bytes `null`
        // (movl $0x6c6c756e at 0x2efb454). The crate has no writer for it to compare.
        "fileSnapshot" => "null".to_string(),
        "userRole" => {
            let who = || addr20(&a()[1]);
            match a()[0].u() {
                0 => UserRoleReply::Missing,
                1 => UserRoleReply::User,
                2 => UserRoleReply::Agent { user: who() },
                3 => UserRoleReply::Vault,
                4 => UserRoleReply::SubAccount { master: who() },
                other => panic!("role tag {other}"),
            }
            .to_json()
        }
        // Option<bool> and the five-tag enum are written by the handler from the stored
        // state; map each reply value to a stored state the handler answers with it.
        "userDexAbstraction" => abstraction_reply(
            "userDexAbstraction",
            [UserAbstraction::Disabled, UserAbstraction::Dex, UserAbstraction::Default]
                [a()[0].u() as usize],
        ),
        // Reply tags 3 and 4 are portfolioMargin and unifiedAccount (writer 0x2ede720).
        "userAbstraction" => abstraction_reply(
            "userAbstraction",
            [
                UserAbstraction::Default,
                UserAbstraction::Disabled,
                UserAbstraction::Dex,
                UserAbstraction::Portfolio,
                UserAbstraction::Unified,
            ][a()[0].u() as usize],
        ),
        "approvedBuilders" => {
            let rows: Vec<[u8; 20]> = input.list().iter().map(addr20).collect();
            let request = format!(r#"{{"type":"approvedBuilders","user":"0x{}"}}"#, "11".repeat(20));
            approved_builders_response(request.as_bytes(), |_| rows).body
        }
        "maxMarketOrderNtls" => max_market_order_ntls_rows_json(input.list().iter().map(|row| {
            let r = row.list();
            (u8::try_from(r[0].u()).unwrap(), r[1].f())
        })),
        "perpsAtOpenInterestCap" => {
            perps_at_open_interest_cap_json(&input.list().iter().map(text).collect())
        }
        // r[0] is the node container (tree or ring); r[1] lists the pairs in the order #115
        // iterates it (key order for the tree, head first for the ring).
        "perpCategories" => {
            let pairs: Vec<(String, String)> = a()[1]
                .list()
                .iter()
                .map(|p| (text(&p.list()[0]), text(&p.list()[1])))
                .collect();
            perp_categories_json(pairs.iter().map(|(c, k)| (c.as_str(), k.as_str())))
        }
        "borrowLendReserveState" => match input {
            V::None => borrow_lend_reserve_state_json(None),
            V::List(r) => borrow_lend_reserve_state_json(Some(&reserve_state_snapshot(r))),
            other => panic!("reserve {other:?}"),
        },
        "borrowLendUserState" => {
            let [_, rows, health, health_factor] = a() else {
                panic!("borrowLendUserState {input:?}")
            };
            let token_to_state = rows
                .list()
                .iter()
                .map(|row| {
                    let [tok, borrow, supply] = row.list() else {
                        panic!("borrowLendUserState row {row:?}")
                    };
                    (
                        tok.u(),
                        BorrowLendTokenState {
                            borrow: opt_borrow_lend_amount(borrow),
                            supply: opt_borrow_lend_amount(supply),
                        },
                    )
                })
                .collect();
            let health = match health.u() {
                0 => Some(BorrowLendHealth::FullLiquidatable),
                1 => Some(BorrowLendHealth::PartialLiquidatable),
                2 => Some(BorrowLendHealth::AtRisk),
                3 => Some(BorrowLendHealth::Healthy),
                4 => None,
                other => panic!("borrowLend health tag {other}"),
            };
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            snap.borrow_lend_user_states.insert(
                [0x11; 20],
                BorrowLendUserStateSnapshot {
                    token_to_state,
                    health,
                    health_factor: health_factor.opt_f(),
                },
            );
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"borrowLendUserState","user":"0x1111111111111111111111111111111111111111"}"#,
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            reply.body
        }
        "allBorrowLendReserveStates" => {
            let [shape, rows] = a() else {
                panic!("allBorrowLendReserveStates {input:?}")
            };
            let parsed: Vec<(u64, Option<BorrowLendReserveStateSnapshot>)> = rows
                .list()
                .iter()
                .map(|row| {
                    let [tok, res] = row.list() else {
                        panic!("allBorrowLendReserveStates row {row:?}")
                    };
                    let opt = match res {
                        V::None => None,
                        V::List(r) => Some(reserve_state_snapshot(r)),
                        other => panic!("reserve entry {other:?}"),
                    };
                    (tok.u(), opt)
                })
                .collect();
            let writer_body = all_borrow_lend_reserve_states_json(
                parsed.iter().map(|(tok, opt)| (*tok, opt.as_ref())),
            );
            // BTreeMap-shaped cases (shape tag 0) also match the HTTP handler end-to-end.
            if shape.list()[0].u() == 0 {
                let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
                for (tok, opt) in parsed {
                    snap.borrow_lend_reserve_states.insert(tok, opt);
                }
                let reply = InfoApiServer::new(snap).handle_post(
                    Ipv4Addr::LOCALHOST.into(),
                    br#"{"type":"allBorrowLendReserveStates"}"#,
                    0.001,
                );
                assert_eq!(reply.status, 200, "{}", reply.body);
                assert_eq!(reply.body, writer_body);
            }
            writer_body
        }
        "perpAnnotation" | "tokenAnnotation" => match input {
            V::None => annotation_opt_json(None),
            V::List(r) => annotation_opt_json(Some(&AssetAnnotationSnapshot {
                category: text(&r[0]),
                description: text(&r[1]),
                keywords: r[2].list().iter().map(text).collect(),
                display_name: match &r[3] {
                    V::None => None,
                    v => Some(text(v)),
                },
            })),
            other => panic!("annotation {other:?}"),
        },
        "spotDeployState" => {
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            snap.spot_deploy_states.insert(
                [0x11; 20],
                SpotDeployStateSnapshot {
                    states: a()[0].list().iter().map(spot_deploy_token).collect(),
                    gas_auction: auction(&a()[1]),
                },
            );
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"spotDeployState","user":"0x1111111111111111111111111111111111111111"}"#,
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            reply.body
        }
        "outcomeTemplates" => {
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            snap.outcome_templates = a().iter().map(outcome_template).collect();
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"outcomeTemplates"}"#,
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            reply.body
        }
        "aqav2InterestHistory" => {
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            // A present empty map answers [], whereas a missing token answers null.
            if !matches!(input, V::None) {
                let rows = a()[1].list().iter().map(interest_entry).collect();
                snap.aqav2_interest_history.insert(0, rows);
            }
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"aqav2InterestHistory","token":0}"#,
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            reply.body
        }
        "gossipPriorityAuctionStatus" => {
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            if !matches!(input, V::None) {
                snap.gossip_priority_auction_status = Some(GossipPriorityAuctionStatusSnapshot {
                    priority_slots: a()[0].list().iter().map(ipv4_slot).collect(),
                    auctions: a()[1]
                        .list()
                        .iter()
                        .map(|row| auction(row).expect("non-optional auction row"))
                        .collect(),
                });
            }
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"gossipPriorityAuctionStatus"}"#,
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            reply.body
        }
        "settledOutcome" => {
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            let outcome_id = match input {
                V::None => 0,
                v => {
                    let entry = settled_outcome_snapshot(v);
                    let id = entry.spec.outcome;
                    snap.settled_outcomes.insert(id, entry);
                    id
                }
            };
            let request = format!(r#"{{"type":"settledOutcome","outcome":{outcome_id}}}"#);
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                request.as_bytes(),
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            reply.body
        }
        "settledQuestion" => {
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            let question_id = match input {
                V::None => 0,
                v => {
                    let [qid, name, desc, fallback, named] = v.list() else {
                        panic!("settledQuestion {v:?}")
                    };
                    let id = qid.u();
                    snap.settled_questions.insert(
                        id,
                        SettledQuestionSnapshot {
                            question: Some(id),
                            name: text(name),
                            description: text(desc),
                            fallback_outcome: fallback.u(),
                            named_outcomes: named.list().iter().map(V::u).collect(),
                        },
                    );
                    id
                }
            };
            let request = format!(r#"{{"type":"settledQuestion","question":{question_id}}}"#);
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                request.as_bytes(),
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            reply.body
        }
        "openOrders" => {
            let rows: Vec<OpenOrderSnapshot> = a()
                .iter()
                .map(|row| {
                    let [coin, side, limit_px, sz, oid, ts, orig_sz, reduce_only, cloid] =
                        row.list()
                    else {
                        panic!("openOrders row {row:?}")
                    };
                    OpenOrderSnapshot {
                        coin: text(coin),
                        side: order_side(side),
                        limit_px: limit_px.f(),
                        sz: sz.f(),
                        oid: oid.u(),
                        timestamp: ts.u(),
                        orig_sz: orig_sz.f(),
                        reduce_only: reduce_only.u() != 0,
                        cloid: opt_cloid(cloid),
                    }
                })
                .collect();
            let writer_body = open_orders_json(&rows);
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            snap.open_orders.insert(
                [0x11; 20],
                rows.iter()
                    .map(|o| FrontendOpenOrderSnapshot {
                        coin: o.coin.clone(),
                        side: o.side,
                        limit_px: o.limit_px,
                        sz: o.sz,
                        oid: o.oid,
                        timestamp: o.timestamp,
                        orig_sz: o.orig_sz,
                        reduce_only: o.reduce_only,
                        cloid: o.cloid,
                        ..FrontendOpenOrderSnapshot::default()
                    })
                    .collect(),
            );
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"openOrders","user":"0x1111111111111111111111111111111111111111"}"#,
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_eq!(reply.body, writer_body);
            writer_body
        }
        "frontendOpenOrders" => {
            let rows: Vec<FrontendOpenOrderSnapshot> = a().iter().map(frontend_order).collect();
            let writer_body = frontend_open_orders_json(&rows);
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            snap.open_orders.insert([0x11; 20], rows);
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"frontendOpenOrders","user":"0x1111111111111111111111111111111111111111"}"#,
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_eq!(reply.body, writer_body);
            writer_body
        }
        "exchangeStatus" => {
            let [statuses, time] = a() else {
                panic!("exchangeStatus {input:?}")
            };
            let special_statuses: Option<Vec<String>> = match statuses {
                V::None => None,
                V::List(items) => Some(items.iter().map(text).collect()),
                other => panic!("specialStatuses {other:?}"),
            };
            let time_ms = time.u();
            let snap_val = ExchangeStatusSnapshot {
                special_statuses: special_statuses.clone(),
                time: time_ms,
            };
            let writer_body = exchange_status_json(special_statuses.as_deref(), time_ms);
            assert_eq!(snap_val.to_json(), writer_body);
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, time_ms);
            snap.exchange_special_statuses = special_statuses;
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"exchangeStatus"}"#,
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_eq!(reply.body, writer_body);
            writer_body
        }
        "perpDexs" => {
            let rows: Vec<Option<PerpDexSnapshot>> = a()
                .iter()
                .map(|item| match item {
                    V::None => None,
                    V::List(fields) => {
                        let [name, full_name, deployer, oracle_updater, fee_recipient, oi_cap, sub_dep, fund_mult, fund_rate, fund_clamp] =
                            fields.as_slice()
                        else {
                            panic!("perpDexs row {item:?}")
                        };
                        Some(PerpDexSnapshot {
                            name: text(name),
                            full_name: text(full_name),
                            deployer: addr20(deployer),
                            oracle_updater: opt_addr(oracle_updater),
                            fee_recipient: opt_addr(fee_recipient),
                            asset_to_streaming_oi_cap: str_f64_map(oi_cap),
                            sub_deployers: sub_deployers_vec(sub_dep),
                            asset_to_funding_multiplier: str_f64_map(fund_mult),
                            asset_to_funding_interest_rate: str_f64_map(fund_rate),
                            asset_to_funding_clamp: str_f64_map(fund_clamp),
                        })
                    }
                    other => panic!("perpDexs item {other:?}"),
                })
                .collect();
            let writer_body = perp_dexs_json(&rows);
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            snap.perp_dex_entries = rows;
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"perpDexs"}"#,
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_eq!(reply.body, writer_body);
            writer_body
        }
        "outcomeMeta" => {
            let [outcomes_v, questions_v, deployers_v, fee_scale_v] = a() else {
                panic!("outcomeMeta {input:?}")
            };
            let outcomes = outcomes_v
                .list()
                .iter()
                .map(|o| {
                    let [oid, name, desc, sides, quote, venue, dfee] = o.list() else {
                        panic!("outcomeMeta outcome {o:?}")
                    };
                    let [s0, s1] = sides.list() else {
                        panic!("outcomeMeta sides {sides:?}")
                    };
                    OutcomeSpecEntry {
                        outcome: oid.u(),
                        name: text(name),
                        description: text(desc),
                        side_specs: [
                            OutcomeSideSpec { name: text(s0) },
                            OutcomeSideSpec { name: text(s1) },
                        ],
                        quote_token: text(quote),
                        venue: match venue {
                            V::None => None,
                            v => Some(text(v)),
                        },
                        deployer_fee_scale: dfee.f(),
                    }
                })
                .collect();
            let questions = questions_v
                .list()
                .iter()
                .map(|q| {
                    let [qid, name, desc, fallback, named, settled_named] = q.list() else {
                        panic!("outcomeMeta question {q:?}")
                    };
                    OutcomeQuestionEntry {
                        question: qid.u(),
                        name: text(name),
                        description: text(desc),
                        fallback_outcome: fallback.u(),
                        named_outcomes: named.list().iter().map(V::u).collect(),
                        settled_named_outcomes: settled_named.list().iter().map(V::u).collect(),
                    }
                })
                .collect();
            let deployers = deployers_v
                .list()
                .iter()
                .map(|d| {
                    let [deployer, venue, deactivated, sub_dep] = d.list() else {
                        panic!("outcomeMeta deployer {d:?}")
                    };
                    OutcomeDeployerEntry {
                        deployer: addr20(deployer),
                        venue: text(venue),
                        deactivated: deactivated.u() != 0,
                        sub_deployers: outcome_sub_deployers_vec(sub_dep),
                    }
                })
                .collect();
            let meta = OutcomeMetaSnapshot {
                outcomes,
                questions,
                deployers,
                fee_scale: fee_scale_v.f(),
            };
            let writer_body = outcome_meta_json(&meta);
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            snap.outcome_meta = meta;
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"outcomeMeta"}"#,
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_eq!(reply.body, writer_body);
            writer_body
        }
        "userStarState" => {
            let [_shape, pairs] = a() else {
                panic!("userStarState {input:?}")
            };
            let entries: Vec<(String, Option<UserStarDexState>)> = pairs
                .list()
                .iter()
                .map(|pair| {
                    let [dex, state] = pair.list() else {
                        panic!("userStarState pair {pair:?}")
                    };
                    let st = match state {
                        V::None => None,
                        V::List(b) => {
                            let [ro, bd] = b.as_slice() else {
                                panic!("userStarDexState {state:?}")
                            };
                            Some(UserStarDexState {
                                is_reduce_only: ro.u() != 0,
                                is_backstop_liquidator_deposit_allowed: bd.u() != 0,
                            })
                        }
                        other => panic!("userStarDexState {other:?}"),
                    };
                    (text(dex), st)
                })
                .collect();
            let writer_body = user_star_state_json(&entries);
            let user = [0x11; 20];
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            snap.user_star_states.insert(
                user,
                UserStarStateSnapshot {
                    dex_to_state: entries,
                },
            );
            let req = format!(r#"{{"type":"userStarState","user":"0x{}"}}"#, "11".repeat(20));
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                req.as_bytes(),
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_eq!(reply.body, writer_body);
            writer_body
        }
        "leadingVaults" => {
            let entries = leading_vault_entries(input);
            let writer_body = leading_vaults_json(&entries);
            let leader = [0x11; 20];
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            snap.vaults = Some(
                entries
                    .iter()
                    .map(|e| VaultSnapshot {
                        name: e.name.clone(),
                        vault_address: e.address,
                        leader,
                        is_closed: false,
                        relationship: VaultRelationship::Normal,
                        create_time_millis: 0,
                        equity: 0,
                    })
                    .collect(),
            );
            let req = format!(r#"{{"type":"leadingVaults","user":"0x{}"}}"#, "11".repeat(20));
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                req.as_bytes(),
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_eq!(reply.body, writer_body);
            writer_body
        }
        "extraAgents" => {
            let entries: Vec<ExtraAgentEntry> = a()
                .iter()
                .map(|row| {
                    let [name, address, valid_until] = row.list() else {
                        panic!("extraAgents row {row:?}")
                    };
                    ExtraAgentEntry {
                        name: text(name),
                        address: addr20(address),
                        valid_until: match valid_until {
                            V::None => None,
                            v => Some(v.u()),
                        },
                    }
                })
                .collect();
            let writer_body = extra_agents_json(&entries);
            if let Some(snapshots) = entries
                .iter()
                .map(extra_agent_snapshot_from_entry)
                .collect::<Option<Vec<ExtraAgentSnapshot>>>()
            {
                let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
                snap.extra_agents.insert([0x11; 20], snapshots);
                let req = format!(r#"{{"type":"extraAgents","user":"0x{}"}}"#, "11".repeat(20));
                let reply = InfoApiServer::new(snap).handle_post(
                    Ipv4Addr::LOCALHOST.into(),
                    req.as_bytes(),
                    0.001,
                );
                assert_eq!(reply.status, 200, "{}", reply.body);
                assert_eq!(reply.body, writer_body);
            }
            writer_body
        }
        "meta" => {
            let meta = perp_meta_snapshot(input);
            let writer_body = perp_meta_snapshot_json(&meta);
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            snap.perp_universe = meta.universe;
            snap.perp_margin_tables = meta.margin_tables;
            snap.perp_collateral_token = meta.collateral_token;
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"meta"}"#,
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_eq!(reply.body, writer_body);
            writer_body
        }
        "allPerpMetas" => {
            let metas: Vec<PerpMetaSnapshot> = a().iter().map(perp_meta_snapshot).collect();
            let writer_body = all_perp_metas_json(&metas);
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            snap.all_perp_metas = Some(metas);
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"allPerpMetas"}"#,
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_eq!(reply.body, writer_body);
            writer_body
        }
        "spotMeta" => {
            let spot = spot_meta_snapshot(input);
            let writer_body = spot.to_json(true);
            let stripped_body = spot.to_json(false);
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            snap.spot_meta = Some(spot);
            let mut srv = InfoApiServer::new(snap);
            let reply_with_debug = srv.handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"spotMeta","includeDebugDetails":true}"#,
                0.001,
            );
            assert_eq!(reply_with_debug.status, 200, "{}", reply_with_debug.body);
            assert_eq!(reply_with_debug.body, writer_body);
            let reply_default = srv.handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"spotMeta"}"#,
                0.001,
            );
            assert_eq!(reply_default.status, 200, "{}", reply_default.body);
            assert_eq!(reply_default.body, stripped_body);
            writer_body
        }
        "perpConciseAnnotations" => {
            let [shape, rows] = a() else {
                panic!("perpConciseAnnotations {input:?}")
            };
            let parsed: Vec<(String, AssetAnnotationSnapshot)> = rows
                .list()
                .iter()
                .map(|pair| {
                    let [coin, ann] = pair.list() else {
                        panic!("perpConciseAnnotations pair {pair:?}")
                    };
                    (text(coin), concise_annotation_snapshot(ann))
                })
                .collect();
            let writer_body = perp_concise_annotations_json(
                parsed.iter().map(|(c, a)| (c.as_str(), a)),
            );
            if shape.list()[0].u() == 0 {
                let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
                for (coin, ann) in parsed {
                    snap.perp_annotations.insert(coin, ann);
                }
                let reply = InfoApiServer::new(snap).handle_post(
                    Ipv4Addr::LOCALHOST.into(),
                    br#"{"type":"perpConciseAnnotations"}"#,
                    0.001,
                );
                assert_eq!(reply.status, 200, "{}", reply.body);
                assert_eq!(reply.body, writer_body);
            }
            writer_body
        }
        "tokenConciseAnnotations" => {
            let [shape, rows] = a() else {
                panic!("tokenConciseAnnotations {input:?}")
            };
            let parsed: Vec<(u64, AssetAnnotationSnapshot)> = rows
                .list()
                .iter()
                .map(|pair| {
                    let [tok, ann] = pair.list() else {
                        panic!("tokenConciseAnnotations pair {pair:?}")
                    };
                    (tok.u(), concise_annotation_snapshot(ann))
                })
                .collect();
            let writer_body = token_concise_annotations_json(
                parsed.iter().map(|(t, a)| (*t, a)),
            );
            if shape.list()[0].u() == 0 {
                let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
                for (tok, ann) in parsed {
                    snap.token_annotations.insert(tok, ann);
                }
                let reply = InfoApiServer::new(snap).handle_post(
                    Ipv4Addr::LOCALHOST.into(),
                    br#"{"type":"tokenConciseAnnotations"}"#,
                    0.001,
                );
                assert_eq!(reply.status, 200, "{}", reply.body);
                assert_eq!(reply.body, writer_body);
            }
            writer_body
        }
        "clearinghouseState" => {
            let ch = parse_clearinghouse_state(input);
            let wire_body = clearinghouse_state_wire_json(&ch);
            let has_flat = ch.asset_positions.iter().any(|p| p.values.signed_size == 0.0);
            if !has_flat {
                assert_eq!(clearinghouse_state_json(&ch), wire_body);
                let user = [0x11; 20];
                let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, ch.time);
                snap.clearinghouse_states.insert(
                    user,
                    PerpClearinghouseSummary {
                        margin_summary: ch.margin_summary.clone(),
                        cross_margin_summary: ch.cross_margin_summary.clone(),
                        cross_maintenance_margin_used: ch.cross_maintenance_margin_used.clone(),
                        withdrawable: ch.withdrawable.clone(),
                        time: ch.time,
                    },
                );
                snap.asset_positions.insert(user, ch.asset_positions.clone());
                let req = format!(
                    r#"{{"type":"clearinghouseState","user":"0x{}"}}"#,
                    "11".repeat(20)
                );
                let reply = InfoApiServer::new(snap).handle_post(
                    Ipv4Addr::LOCALHOST.into(),
                    req.as_bytes(),
                    0.001,
                );
                assert_eq!(reply.status, 200, "{}", reply.body);
                assert_eq!(reply.body, wire_body);
            } else {
                // #115's reply writer 0x2ec8ab0 emits szi == 0.0 rows verbatim, whereas
                // clearinghouse_state_json folds the 0x2c7fd9d producer filter.
                assert_ne!(clearinghouse_state_json(&ch), wire_body);
                let mut non_flat = ch.clone();
                non_flat
                    .asset_positions
                    .retain(|p| p.values.signed_size != 0.0);
                assert_eq!(
                    clearinghouse_state_json(&ch),
                    clearinghouse_state_wire_json(&non_flat)
                );
            }
            wire_body
        }
        "spotClearinghouseState" => {
            let (sp_wire, all_btree_compatible) = parse_spot_state_wire(input);
            let wire_body = spot_clearinghouse_state_wire_json(&sp_wire);
            if all_btree_compatible {
                let sp_btree = spot_wire_to_btree(&sp_wire);
                assert_eq!(sp_btree.to_json(), wire_body);
                let user = [0x11; 20];
                let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
                snap.spot_states.insert(user, sp_btree);
                let req = format!(
                    r#"{{"type":"spotClearinghouseState","user":"0x{}"}}"#,
                    "11".repeat(20)
                );
                let reply = InfoApiServer::new(snap).handle_post(
                    Ipv4Addr::LOCALHOST.into(),
                    req.as_bytes(),
                    0.001,
                );
                assert_eq!(reply.status, 200, "{}", reply.body);
                assert_eq!(reply.body, wire_body);
            }
            wire_body
        }
        "activeAssetData" => {
            let [user_v, coin_v, lev_v, max_szs_v, avail_v, mark_px_v] = a() else {
                panic!("activeAssetData {input:?}")
            };
            let user = addr20(user_v);
            let coin = text(coin_v);
            let max_szs = max_szs_v.list();
            let avail = avail_v.list();
            let data = ActiveAssetDataSnapshot {
                leverage: parse_leverage(lev_v),
                max_trade_szs: [wire_amount(max_szs[0].f()), wire_amount(max_szs[1].f())],
                available_to_trade: [wire_amount(avail[0].f()), wire_amount(avail[1].f())],
                mark_px: wire_amount(mark_px_v.f()),
            };
            let writer_body = data.to_json(&user, &coin);
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            // The coin must be listed: #115 0x2b7ca30 resolves it before the reply.
            snap.perp_universe.push(PerpMetaEntry {
                name: coin.clone(),
                ..PerpMetaEntry::default()
            });
            snap.active_asset_data
                .insert((user, coin.clone()), data);
            let user_hex: String = user.iter().map(|b| format!("{b:02x}")).collect();
            let req = format!(
                r#"{{"type":"activeAssetData","user":"0x{user_hex}","coin":{}}}"#,
                json_escape_test(&coin)
            );
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                req.as_bytes(),
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_eq!(reply.body, writer_body);
            writer_body
        }
        "vaultSummaries" => {
            let rows: Vec<VaultSummary> = a()
                .iter()
                .map(|row| {
                    let [name, vaddr, leader, tvl, closed, rel, created] = row.list() else {
                        panic!("vaultSummaries row {row:?}")
                    };
                    let relationship = match rel.list() {
                        [V::U(0)] => VaultRelationship::Normal,
                        [V::U(1)] => VaultRelationship::Child,
                        [V::U(2), children] => VaultRelationship::Parent {
                            child_addresses: children.list().iter().map(addr20).collect(),
                        },
                        other => panic!("vault relationship {other:?}"),
                    };
                    VaultSummary {
                        name: text(name),
                        vault_address: addr20(vaddr),
                        leader: addr20(leader),
                        tvl: tvl.f(),
                        is_closed: closed.u() != 0,
                        relationship,
                        create_time_millis: created.u(),
                    }
                })
                .collect();
            let mut buf = Vec::new();
            write_vault_summaries(&mut buf, &rows).unwrap();
            let writer_body = String::from_utf8(buf).unwrap();
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 0);
            snap.vault_cache = VaultSummaryCache::from_startup_build(rows);
            snap.vault_now_ms = 0;
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                br#"{"type":"vaultSummaries"}"#,
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_eq!(reply.body, writer_body);
            writer_body
        }
        "subAccounts" => {
            let rows: Option<Vec<SubAccountEntry>> = match input {
                V::None => None,
                V::List(items) => Some(
                    items
                        .iter()
                        .map(|row| {
                            let [name, sub_user, master, ch_v, sp_v] = row.list() else {
                                panic!("subAccounts row {row:?}")
                            };
                            let (sp_wire, ok) = parse_spot_state_wire(sp_v);
                            assert!(ok, "nested subAccounts spotState should be BTreeMap-ordered");
                            SubAccountEntry {
                                name: text(name),
                                sub_account_user: addr20(sub_user),
                                master: addr20(master),
                                clearinghouse_state: parse_clearinghouse_state(ch_v),
                                spot_state: spot_wire_to_btree(&sp_wire),
                            }
                        })
                        .collect(),
                ),
                other => panic!("subAccounts {other:?}"),
            };
            let writer_body = sub_accounts_json(rows.as_deref());
            let user = [0x11; 20];
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            if let Some(rows) = rows {
                snap.sub_accounts.insert(user, rows);
            }
            let req = format!(
                r#"{{"type":"subAccounts","user":"0x{}"}}"#,
                "11".repeat(20)
            );
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                req.as_bytes(),
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_eq!(reply.body, writer_body);
            writer_body
        }
        "subAccounts2" => {
            let rows: Option<Vec<SubAccount2Entry>> = match input {
                V::None => None,
                V::List(items) => Some(
                    items
                        .iter()
                        .map(|row| {
                            let [name, sub_user, master, dex_map_v, sp_v, abs_v] = row.list()
                            else {
                                panic!("subAccounts2 row {row:?}")
                            };
                            let [_shape, pairs_v] = dex_map_v.list() else {
                                panic!("dexToClearinghouseState {dex_map_v:?}")
                            };
                            let dex_to_clearinghouse_state = pairs_v
                                .list()
                                .iter()
                                .map(|pair| {
                                    let [dex, ch_v] = pair.list() else {
                                        panic!("dexToClearinghouseState pair {pair:?}")
                                    };
                                    (text(dex), parse_clearinghouse_state(ch_v))
                                })
                                .collect();
                            let (sp_wire, ok) = parse_spot_state_wire(sp_v);
                            assert!(ok, "nested subAccounts2 spotState should be BTreeMap-ordered");
                            SubAccount2Entry {
                                name: text(name),
                                sub_account_user: addr20(sub_user),
                                master: addr20(master),
                                dex_to_clearinghouse_state,
                                spot_state: spot_wire_to_btree(&sp_wire),
                                abstraction: SubAccountAbstraction::from_byte(
                                    u8::try_from(abs_v.u()).unwrap(),
                                )
                                .unwrap(),
                            }
                        })
                        .collect(),
                ),
                other => panic!("subAccounts2 {other:?}"),
            };
            let writer_body = sub_accounts2_json(rows.as_deref());
            let user = [0x11; 20];
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            if let Some(rows) = rows {
                snap.sub_accounts_2.insert(user, rows);
            }
            let req = format!(
                r#"{{"type":"subAccounts2","user":"0x{}"}}"#,
                "11".repeat(20)
            );
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                req.as_bytes(),
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_eq!(reply.body, writer_body);
            writer_body
        }
        "webData2" => web_data2_reply(input).to_json(),
        "webData3" => web_data3_reply(input).to_json(),
        "userFees" => {
            let [daily_v, vip_v, mm_v, stake_v, sched_v, user_v, trial_v, next_v, active_v, link_v] =
                a()
            else {
                panic!("userFees {input:?}")
            };
            let sched = sched_v.list();
            let u = user_v.list();
            let act = active_v.list();
            let fees = UserFeesSnapshot {
                daily_user_vlm: daily_v
                    .list()
                    .iter()
                    .map(|row| {
                        let [ymd, uc, ua, ex] = row.list() else {
                            panic!("dailyUserVlm {row:?}")
                        };
                        DailyUserVlmEntry {
                            date: format_wire_date(ymd),
                            user_cross: wire_amount(uc.f()),
                            user_add: wire_amount(ua.f()),
                            exchange: wire_amount(ex.f()),
                        }
                    })
                    .collect(),
                fee_schedule: FeeScheduleSnapshot {
                    cross: wire_amount(sched[0].f()),
                    add: wire_amount(sched[1].f()),
                    spot_cross: wire_amount(sched[2].f()),
                    spot_add: wire_amount(sched[3].f()),
                    referral_discount: wire_amount(sched[4].f()),
                    vip: vip_v
                        .list()
                        .iter()
                        .map(|r| {
                            let r = r.list();
                            VipFeeTier {
                                ntl_cutoff: wire_amount(r[0].f()),
                                cross: wire_amount(r[1].f()),
                                add: wire_amount(r[2].f()),
                                spot_cross: wire_amount(r[3].f()),
                                spot_add: wire_amount(r[4].f()),
                            }
                        })
                        .collect(),
                    mm: mm_v
                        .list()
                        .iter()
                        .map(|r| {
                            let r = r.list();
                            MmFeeTier {
                                maker_fraction_cutoff: wire_amount(r[0].f()),
                                add: wire_amount(r[1].f()),
                            }
                        })
                        .collect(),
                    staking_discount_tiers: stake_v
                        .list()
                        .iter()
                        .map(|r| {
                            let r = r.list();
                            StakingDiscountTier {
                                bps_of_max_supply: wire_amount(r[0].f()),
                                discount: wire_amount(r[1].f()),
                            }
                        })
                        .collect(),
                },
                user_cross_rate: wire_amount(u[0].f()),
                user_add_rate: wire_amount(u[1].f()),
                user_spot_cross_rate: wire_amount(u[2].f()),
                user_spot_add_rate: wire_amount(u[3].f()),
                active_referral_discount: wire_amount(u[4].f()),
                fee_trial_escrow: wire_amount(u[5].f()),
                trial: match trial_v {
                    V::None => None,
                    V::List(t) => Some(FeeTrialSnapshot {
                        perp_cross_base_rate: wire_amount(t[0].f()),
                        perp_add_base_rate: wire_amount(t[1].f()),
                        spot_cross_base_rate: wire_amount(t[2].f()),
                        spot_add_base_rate: wire_amount(t[3].f()),
                        end_timestamp: t[4].u(),
                    }),
                    other => panic!("trial {other:?}"),
                },
                next_trial_available_timestamp: match next_v {
                    V::None => None,
                    v => Some(v.u()),
                },
                staking_link: match link_v {
                    V::None => None,
                    V::List(l) => Some(match l[0].u() {
                        0 => StakingLinkStatus::Requested {
                            staking_user: addr20(&l[1]),
                        },
                        1 => StakingLinkStatus::TradingUser {
                            staking_user: addr20(&l[1]),
                        },
                        2 => StakingLinkStatus::StakingUser {
                            trading_user: addr20(&l[1]),
                        },
                        other => panic!("stakingLink tag {other}"),
                    }),
                    other => panic!("stakingLink {other:?}"),
                },
                active_staking_discount: StakingDiscountTier {
                    bps_of_max_supply: wire_amount(act[0].f()),
                    discount: wire_amount(act[1].f()),
                },
            };
            let writer_body = fees.to_json();
            let user = [0x11; 20];
            let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
            snap.user_fees.insert(user, fees);
            let req = format!(r#"{{"type":"userFees","user":"0x{}"}}"#, "11".repeat(20));
            let reply = InfoApiServer::new(snap).handle_post(
                Ipv4Addr::LOCALHOST.into(),
                req.as_bytes(),
                0.001,
            );
            assert_eq!(reply.status, 200, "{}", reply.body);
            assert_eq!(reply.body, writer_body);
            writer_body
        }
        other => panic!("unknown reply kind {other}"),
    }
}

fn extra_agent_snapshot_from_entry(entry: &ExtraAgentEntry) -> Option<ExtraAgentSnapshot> {
    let Some(ms) = entry.valid_until else {
        return Some(ExtraAgentSnapshot {
            name: entry.name.clone(),
            address: entry.address,
            packed_date: 0,
            seconds: 0,
            nanoseconds: 0,
        });
    };
    // 9999-12-31T23:59:59.999Z; skip unrepresentable u64::MAX boundary rows.
    if ms > 253_402_300_799_999 {
        return None;
    }
    let total_secs = ms / 1_000;
    let rem_ms = (ms % 1_000) as u32;
    let mut days = total_secs / 86_400;
    let seconds = (total_secs % 86_400) as u32;
    let mut year = 1970i32;
    loop {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let year_days = if leap { 366 } else { 365 };
        if days < year_days {
            break;
        }
        days -= year_days;
        year += 1;
    }
    let ordinal = (days as i32) + 1;
    Some(ExtraAgentSnapshot {
        name: entry.name.clone(),
        address: entry.address,
        packed_date: (year << 13) | (ordinal << 4),
        seconds,
        nanoseconds: rem_ms * 1_000_000,
    })
}

/// Answer one abstraction request through the handler for a user stored with `mode`.
fn reserve_state_snapshot(r: &[V]) -> BorrowLendReserveStateSnapshot {
    BorrowLendReserveStateSnapshot {
        utilization: r[0].opt_f().map(wire_amount),
        oracle_px: r[1].opt_f().map(wire_amount),
        total_supplied: r[2].opt_f().map(wire_amount),
        total_borrowed: r[3].opt_f().map(wire_amount),
        borrow_yearly_rate: wire_amount(r[4].f()),
        supply_yearly_rate: wire_amount(r[5].f()),
        balance: wire_amount(r[6].f()),
        ltv: wire_amount(r[7].f()),
    }
}

fn opt_borrow_lend_amount(v: &V) -> Option<BorrowLendAmount> {
    match v {
        V::None => None,
        V::List(p) => {
            let [basis, value] = p.as_slice() else {
                panic!("BorrowLendAmount {v:?}")
            };
            Some(BorrowLendAmount {
                basis: basis.f(),
                value: value.f(),
            })
        }
        other => panic!("BorrowLendAmount {other:?}"),
    }
}

fn order_side(v: &V) -> OrderSide {
    match v.u() {
        0 => OrderSide::Buy,
        1 => OrderSide::Sell,
        other => panic!("order side {other}"),
    }
}

fn opt_order_tif(v: &V) -> Option<OrderTif> {
    match v.u() {
        0 => Some(OrderTif::Alo),
        1 => Some(OrderTif::Ioc),
        2 => Some(OrderTif::Gtc),
        3 => Some(OrderTif::FrontendMarket),
        4 => Some(OrderTif::LiquidationMarket),
        5 => None,
        other => panic!("order tif {other}"),
    }
}

fn opt_cloid(v: &V) -> Option<[u8; 16]> {
    match v {
        V::None => None,
        V::Bytes(b) => Some(b.as_slice().try_into().expect("16-byte cloid")),
        other => panic!("cloid {other:?}"),
    }
}

fn opt_addr(v: &V) -> Option<[u8; 20]> {
    match v {
        V::None => None,
        other => Some(addr20(other)),
    }
}

fn str_f64_map(v: &V) -> Vec<(String, f64)> {
    let [_shape, pairs] = v.list() else {
        panic!("L1Map<String, f64> {v:?}")
    };
    pairs
        .list()
        .iter()
        .map(|pair| {
            let [k, val] = pair.list() else {
                panic!("str_f64 pair {pair:?}")
            };
            (text(k), val.f())
        })
        .collect()
}

fn sub_deployer_variant(tag: u64) -> SubDeployerVariant {
    match tag {
        0 => SubDeployerVariant::Hip3Star(Hip3StarSubDeployerVariant::ModifyApproval),
        1 => SubDeployerVariant::Hip3Star(
            Hip3StarSubDeployerVariant::ModifyBackstopLiquidatorApproval,
        ),
        2 => SubDeployerVariant::Hip3Star(Hip3StarSubDeployerVariant::SetReduceOnly),
        3 => SubDeployerVariant::Hip3Star(Hip3StarSubDeployerVariant::Cancel),
        4 => SubDeployerVariant::Hip3Star(Hip3StarSubDeployerVariant::CancelAll),
        5 => SubDeployerVariant::Hip3Star(Hip3StarSubDeployerVariant::Order),
        6 => SubDeployerVariant::Hip3Star(Hip3StarSubDeployerVariant::SendAsset),
        7 => SubDeployerVariant::Hip3Star(Hip3StarSubDeployerVariant::SetOracle),
        8 => SubDeployerVariant::RegisterAsset,
        9 => SubDeployerVariant::SetOracle,
        10 => SubDeployerVariant::InsertMarginTable,
        11 => SubDeployerVariant::SetFeeRecipient,
        12 => SubDeployerVariant::HaltTrading,
        13 => SubDeployerVariant::SetMarginTableIds,
        14 => SubDeployerVariant::SetOpenInterestCaps,
        15 => SubDeployerVariant::SetFundingMultipliers,
        16 => SubDeployerVariant::SetMarginModes,
        17 => SubDeployerVariant::SetDeployerFees,
        18 => SubDeployerVariant::SetFundingInterestRates,
        19 => SubDeployerVariant::DisableDex,
        20 => SubDeployerVariant::SetPerpAnnotation,
        21 => SubDeployerVariant::MigrateDexQuoteToken,
        22 => SubDeployerVariant::SetFundingClamps,
        other => panic!("subDeployer tag {other}"),
    }
}

fn sub_deployers_vec(v: &V) -> Vec<(SubDeployerVariant, std::collections::BTreeSet<[u8; 20]>)> {
    let [_shape, pairs] = v.list() else {
        panic!("subDeployers {v:?}")
    };
    pairs
        .list()
        .iter()
        .map(|pair| {
            let [tag, addrs] = pair.list() else {
                panic!("subDeployers pair {pair:?}")
            };
            let set = addrs.list().iter().map(addr20).collect();
            (sub_deployer_variant(tag.u()), set)
        })
        .collect()
}

fn outcome_sub_deployer_variant(tag: u64) -> OutcomeSubDeployerVariant {
    match tag {
        0 => OutcomeSubDeployerVariant::RegisterAndAssociateNamedOutcomeFromTemplate,
        1 => OutcomeSubDeployerVariant::RegisterQuestionFromTemplate,
        2 => OutcomeSubDeployerVariant::RegisterStandaloneOutcomeFromTemplate,
        3 => OutcomeSubDeployerVariant::SettleOutcome,
        4 => OutcomeSubDeployerVariant::SettleQuestion,
        other => panic!("outcome subDeployer tag {other}"),
    }
}

fn outcome_sub_deployers_vec(
    v: &V,
) -> Vec<(OutcomeSubDeployerVariant, std::collections::BTreeSet<[u8; 20]>)> {
    let [_shape, pairs] = v.list() else {
        panic!("outcome subDeployers {v:?}")
    };
    pairs
        .list()
        .iter()
        .map(|pair| {
            let [tag, addrs] = pair.list() else {
                panic!("outcome subDeployers pair {pair:?}")
            };
            let set = addrs.list().iter().map(addr20).collect();
            (outcome_sub_deployer_variant(tag.u()), set)
        })
        .collect()
}

fn frontend_order(v: &V) -> FrontendOpenOrderSnapshot {
    let [coin, side, limit_px, sz, oid, ts, trig_cond, is_trig, trig_px, children, is_pos_tpsl, reduce_only, order_type, orig_sz, tif, cloid] =
        v.list()
    else {
        panic!("frontendOpenOrders row {v:?}")
    };
    FrontendOpenOrderSnapshot {
        coin: text(coin),
        side: order_side(side),
        limit_px: limit_px.f(),
        sz: sz.f(),
        oid: oid.u(),
        timestamp: ts.u(),
        trigger_condition: text(trig_cond),
        is_trigger: is_trig.u() != 0,
        trigger_px: trig_px.f(),
        children: children.list().iter().map(frontend_order).collect(),
        is_position_tpsl: is_pos_tpsl.u() != 0,
        reduce_only: reduce_only.u() != 0,
        order_type: text(order_type),
        orig_sz: orig_sz.f(),
        tif: opt_order_tif(tif),
        cloid: opt_cloid(cloid),
    }
}

fn abstraction_reply(kind: &str, mode: UserAbstraction) -> String {
    let user = [0x11; 20];
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snap.abstraction = AbstractionState::default();
    snap.abstraction.users.insert(user, mode);
    let mut server = InfoApiServer::new(snap);
    let request = format!(r#"{{"type":"{kind}","user":"0x{}"}}"#, "11".repeat(20));
    let reply = server.handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), request.as_bytes(), 0.001);
    assert_eq!(reply.status, 200, "{kind}: {}", reply.body);
    reply.body
}

fn wire_datetime(v: &V) -> WireDateTime {
    let [y, mo, d, h, mi, s, ns] = v.list() else {
        panic!("WireDateTime {v:?}")
    };
    WireDateTime::new(
        i32::try_from(y.i()).unwrap(),
        u8::try_from(mo.u()).unwrap(),
        u8::try_from(d.u()).unwrap(),
        u8::try_from(h.u()).unwrap(),
        u8::try_from(mi.u()).unwrap(),
        u8::try_from(s.u()).unwrap(),
        u32::try_from(ns.u()).unwrap(),
    )
}

fn perp_meta_snapshot(v: &V) -> PerpMetaSnapshot {
    let [universe_v, mt_map_v, collateral_v] = v.list() else {
        panic!("PerpMetaSnapshot {v:?}")
    };
    let universe = universe_v
        .list()
        .iter()
        .map(|row| {
            let [sz_dec, name, max_lev, mt_id, only_iso, delisted, margin_mode, growth_mode, last_change, fee_scale] =
                row.list()
            else {
                panic!("PerpMetaEntry {row:?}")
            };
            PerpMetaEntry {
                name: text(name),
                sz_decimals: u8::try_from(sz_dec.u()).unwrap(),
                max_leverage: u8::try_from(max_lev.u()).unwrap(),
                margin_table_id: u32::try_from(mt_id.u()).unwrap(),
                only_isolated: only_iso.u() != 0,
                is_delisted: delisted.u() != 0,
                margin_mode: match margin_mode.u() {
                    0 => PerpMarginMode::Normal,
                    1 => PerpMarginMode::NoCross,
                    2 => PerpMarginMode::StrictIsolated,
                    other => panic!("PerpMarginMode {other}"),
                },
                growth_mode: match growth_mode.u() {
                    0 => PerpGrowthMode::Enabled,
                    1 => PerpGrowthMode::Disabled,
                    2 => PerpGrowthMode::Blocked,
                    other => panic!("PerpGrowthMode {other}"),
                },
                last_fee_scale_change_time: match last_change {
                    V::None => None,
                    dt => Some(wire_datetime(dt)),
                },
                deployer_fee_scale: fee_scale.opt_f(),
            }
        })
        .collect();
    let [_shape, mt_rows_v] = mt_map_v.list() else {
        panic!("marginTables {mt_map_v:?}")
    };
    let margin_tables = mt_rows_v
        .list()
        .iter()
        .map(|row| {
            let [tid, desc, tiers] = row.list() else {
                panic!("marginTable row {row:?}")
            };
            (
                u32::try_from(tid.u()).unwrap(),
                MarginTableSnapshot {
                    description: text(desc),
                    margin_tiers: tiers
                        .list()
                        .iter()
                        .map(|t| MarginTierEntry {
                            lower_bound: wire_amount(t.list()[0].f()),
                            max_leverage: u8::try_from(t.list()[1].u()).unwrap(),
                        })
                        .collect(),
                },
            )
        })
        .collect();
    PerpMetaSnapshot {
        universe,
        margin_tables,
        collateral_token: collateral_v.u(),
    }
}

fn spot_meta_snapshot(v: &V) -> SpotMetaSnapshot {
    let [universe_v, tokens_v] = v.list() else {
        panic!("SpotMetaSnapshot {v:?}")
    };
    let universe = universe_v
        .list()
        .iter()
        .map(|row| {
            let [tok_pair, name, idx, is_canon] = row.list() else {
                panic!("SpotMarket {row:?}")
            };
            let [t0, t1] = tok_pair.list() else {
                panic!("SpotMarket tokens {tok_pair:?}")
            };
            SpotMarketSnapshot {
                tokens: [t0.u(), t1.u()],
                name: text(name),
                index: idx.u(),
                is_canonical: is_canon.u() != 0,
            }
        })
        .collect();
    let tokens = tokens_v
        .list()
        .iter()
        .map(|row| {
            let [name, sz_dec, wei_dec, idx, token_id, is_canon, evm_contract, full_name, fee_share, deployer_label, debug_details] =
                row.list()
            else {
                panic!("SpotToken {row:?}")
            };
            let V::Bytes(tid) = token_id else {
                panic!("tokenId {token_id:?}")
            };
            let evm_contract = match evm_contract {
                V::None => None,
                V::List(ec) => {
                    let [ec_addr, extra_wei] = ec.as_slice() else {
                        panic!("EvmContract {evm_contract:?}")
                    };
                    Some(EvmContract {
                        address: addr20(ec_addr),
                        extra_wei_decimals: i8::try_from(extra_wei.i()).unwrap(),
                    })
                }
                other => panic!("EvmContract {other:?}"),
            };
            let debug_details = match debug_details {
                V::None => None,
                V::List(dd) => {
                    let [deployer, deploy_time] = dd.as_slice() else {
                        panic!("SpotTokenDebugDetails {debug_details:?}")
                    };
                    Some(SpotTokenDebugDetails {
                        deployer: opt_addr(deployer),
                        deploy_time: wire_datetime(deploy_time),
                    })
                }
                other => panic!("SpotTokenDebugDetails {other:?}"),
            };
            SpotTokenSnapshot {
                name: text(name),
                sz_decimals: u8::try_from(sz_dec.u()).unwrap(),
                wei_decimals: u8::try_from(wei_dec.u()).unwrap(),
                index: idx.u(),
                token_id: tid.as_slice().try_into().unwrap(),
                is_canonical: is_canon.u() != 0,
                evm_contract,
                full_name: match full_name {
                    V::None => None,
                    s => Some(text(s)),
                },
                deployer_trading_fee_share: fee_share.f(),
                deployer_label: match deployer_label {
                    V::None => None,
                    s => Some(text(s)),
                },
                debug_details,
            }
        })
        .collect();
    SpotMetaSnapshot { universe, tokens }
}

fn concise_annotation_snapshot(v: &V) -> AssetAnnotationSnapshot {
    let [category, display_name, keywords] = v.list() else {
        panic!("ConciseAnnotation {v:?}")
    };
    AssetAnnotationSnapshot {
        category: text(category),
        description: String::new(),
        display_name: match display_name {
            V::None => None,
            s => Some(text(s)),
        },
        keywords: keywords.list().iter().map(text).collect(),
    }
}

fn json_escape_test(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_wire_date(ymd: &V) -> String {
    let [y, m, d] = ymd.list() else {
        panic!("date {ymd:?}")
    };
    let year = y.i();
    let month = m.u();
    let day = d.u();
    if (0..=9999).contains(&year) {
        format!("{year:04}-{month:02}-{day:02}")
    } else {
        format!("{year:+05}-{month:02}-{day:02}")
    }
}

fn parse_leverage(v: &V) -> ActiveLeverage {
    match v.list() {
        [V::U(0), val] => ActiveLeverage::Cross {
            value: u32::try_from(val.u()).unwrap(),
        },
        [V::U(1), val, raw_usd] => ActiveLeverage::Isolated {
            value: u32::try_from(val.u()).unwrap(),
            raw_usd: wire_amount(raw_usd.f()),
        },
        other => panic!("leverage {other:?}"),
    }
}

fn parse_margin_summary(v: &V) -> MarginSummaryReply {
    let [av, ntl, raw, mu] = v.list() else {
        panic!("marginSummary {v:?}")
    };
    MarginSummaryReply {
        account_value: wire_amount(av.f()),
        total_ntl_pos: wire_amount(ntl.f()),
        total_raw_usd: wire_amount(raw.f()),
        total_margin_used: wire_amount(mu.f()),
    }
}

fn parse_clearinghouse_state(v: &V) -> ClearinghouseStateReply {
    let [m, cm, cmm, wd, pos_v, time] = v.list() else {
        panic!("clearinghouseState {v:?}")
    };
    let asset_positions = pos_v
        .list()
        .iter()
        .map(|row| {
            let [coin, szi, lev, entry_px, pos_val, upnl, roe, liq_px, margin_used, max_lev, fund] =
                row.list()
            else {
                panic!("assetPosition {row:?}")
            };
            let [f_all, f_open, f_chg] = fund.list() else {
                panic!("cumFunding {fund:?}")
            };
            AssetPositionSnapshot {
                coin: text(coin),
                values: PositionValues {
                    signed_size: szi.f(),
                    position_value: pos_val.f(),
                    unrealized_pnl: upnl.f(),
                    entry_price: entry_px.opt_f(),
                },
                leverage: parse_leverage(lev),
                return_on_equity: roe.f(),
                liquidation_price: liq_px.opt_f(),
                margin_used: margin_used.f(),
                max_leverage: u8::try_from(max_lev.u()).unwrap(),
                funding_all_time: f_all.f(),
                funding_since_open: f_open.f(),
                funding_since_change: f_chg.f(),
            }
        })
        .collect();
    ClearinghouseStateReply {
        margin_summary: parse_margin_summary(m),
        cross_margin_summary: parse_margin_summary(cm),
        cross_maintenance_margin_used: wire_amount(cmm.f()),
        withdrawable: wire_amount(wd.f()),
        asset_positions,
        time: time.u(),
    }
}

fn parse_opt_u64_f64_map(v: &V) -> (Option<Vec<(u64, String)>>, bool) {
    match v {
        V::None => (None, true),
        V::List(items) => {
            let [shape, pairs_v] = items.as_slice() else {
                panic!("opt u64_f64 map {v:?}")
            };
            let pairs: Vec<(u64, String)> = pairs_v
                .list()
                .iter()
                .map(|p| {
                    let [tok, val] = p.list() else {
                        panic!("u64_f64 pair {p:?}")
                    };
                    (tok.u(), wire_amount(val.f()))
                })
                .collect();
            let btree_ok = shape.list()[0].u() == 0 || pairs.is_empty();
            (Some(pairs), btree_ok)
        }
        other => panic!("opt u64_f64 map {other:?}"),
    }
}

fn parse_spot_state_wire(v: &V) -> (SpotStateWireReply, bool) {
    let [pm_en, bals_v, esc_v, pm_ratio, b_map_v, s_map_v, a_map_v] = v.list() else {
        panic!("spotClearinghouseState {v:?}")
    };
    let balances = bals_v
        .list()
        .iter()
        .map(|row| {
            let [coin, tok, tot, hold, entry, spot_hold, ltv, borrowed, supplied] = row.list()
            else {
                panic!("balance {row:?}")
            };
            BalanceReply {
                coin: text(coin),
                token: match tok {
                    V::None => None,
                    v => Some(v.u()),
                },
                total: wire_amount(tot.f()),
                hold: wire_amount(hold.f()),
                entry_ntl: wire_amount(entry.f()),
                spot_hold: spot_hold.opt_f().map(wire_amount),
                ltv: ltv.opt_f().map(wire_amount),
                borrowed: borrowed.opt_f().map(wire_amount),
                supplied: supplied.opt_f().map(wire_amount),
            }
        })
        .collect();
    let evm_escrows = esc_v
        .list()
        .iter()
        .map(|row| {
            let [coin, tok, tot] = row.list() else {
                panic!("evmEscrow {row:?}")
            };
            EvmEscrowReply {
                coin: text(coin),
                token: tok.u(),
                total: wire_amount(tot.f()),
            }
        })
        .collect();
    let (borrow, b_ok) = parse_opt_u64_f64_map(b_map_v);
    let (supply, s_ok) = parse_opt_u64_f64_map(s_map_v);
    let (avail, a_ok) = parse_opt_u64_f64_map(a_map_v);
    (
        SpotStateWireReply {
            portfolio_margin_enabled: pm_en.u() != 0,
            balances,
            evm_escrows,
            portfolio_margin_ratio: pm_ratio.opt_f().map(wire_amount),
            token_to_portfolio_borrow_ratio: borrow,
            token_to_portfolio_supply_ratio: supply,
            token_to_available_after_maintenance: avail,
        },
        b_ok && s_ok && a_ok,
    )
}

fn spot_wire_to_btree(w: &SpotStateWireReply) -> SpotStateReply {
    let to_map = |opt: &Option<Vec<(u64, String)>>| {
        opt.as_ref()
            .map(|pairs| pairs.iter().cloned().collect::<std::collections::BTreeMap<_, _>>())
    };
    SpotStateReply {
        portfolio_margin_enabled: w.portfolio_margin_enabled,
        balances: w.balances.clone(),
        evm_escrows: w.evm_escrows.clone(),
        portfolio_margin_ratio: w.portfolio_margin_ratio.clone(),
        token_to_portfolio_borrow_ratio: to_map(&w.token_to_portfolio_borrow_ratio),
        token_to_portfolio_supply_ratio: to_map(&w.token_to_portfolio_supply_ratio),
        token_to_available_after_maintenance: to_map(&w.token_to_available_after_maintenance),
    }
}

fn leading_vault_entries(v: &V) -> Vec<LeadingVaultEntry> {
    v.list()
        .iter()
        .map(|row| {
            let [address, name] = row.list() else {
                panic!("leadingVaults row {row:?}")
            };
            LeadingVaultEntry {
                address: addr20(address),
                name: text(name),
            }
        })
        .collect()
}

fn opt_u(v: &V) -> Option<u64> {
    match v {
        V::None => None,
        v => Some(v.u()),
    }
}

fn perp_asset_ctx(v: &V) -> PerpAssetCtx {
    let [funding, oi, prev, ntl, premium, oracle, mark, mid, impact, base] = v.list() else {
        panic!("assetCtxs row {v:?}")
    };
    PerpAssetCtx {
        funding: funding.f(),
        open_interest: oi.f(),
        prev_day_px: prev.f(),
        day_ntl_vlm: ntl.f(),
        premium: premium.opt_f(),
        oracle_px: oracle.f(),
        mark_px: mark.opt_f(),
        mid_px: mid.opt_f(),
        impact_pxs: match impact {
            V::None => None,
            v => Some([v.list()[0].f(), v.list()[1].f()]),
        },
        day_base_vlm: base.f(),
    }
}

fn spot_asset_ctx(v: &V) -> SpotAssetCtx {
    let [prev, ntl, mark, mid, circulating, coin, total, base] = v.list() else {
        panic!("spotAssetCtxs row {v:?}")
    };
    SpotAssetCtx {
        prev_day_px: prev.f(),
        day_ntl_vlm: ntl.f(),
        mark_px: mark.f(),
        mid_px: mid.opt_f(),
        circulating_supply: circulating.f(),
        coin: text(coin),
        total_supply: total.f(),
        day_base_vlm: base.f(),
    }
}

fn twap_state(v: &V) -> TwapStateReply {
    let [coin, user, side, sz, done_sz, done_ntl, minutes, reduce_only, randomize, time, trigger, stop] =
        v.list()
    else {
        panic!("twapStates row {v:?}")
    };
    TwapStateReply {
        coin: text(coin),
        user: addr20(user),
        side: order_side(side),
        sz: sz.f(),
        executed_sz: done_sz.f(),
        executed_ntl: done_ntl.f(),
        minutes: minutes.u(),
        reduce_only: reduce_only.u() != 0,
        randomize: randomize.u() != 0,
        timestamp: time.u(),
        trigger: match trigger {
            V::None => None,
            v => Some(TwapTrigger {
                px: v.list()[0].f(),
                above: v.list()[1].u() != 0,
            }),
        },
        stop_px: stop.opt_f(),
    }
}

fn web_data2_reply(v: &V) -> WebData2Reply {
    let [ch, vaults, equity, orders, agent, until, ledger, meta, ctxs, now, is_vault, user, twaps, spot, spot_ctxs, opt_out, capped] =
        v.list()
    else {
        panic!("webData2 {v:?}")
    };
    // twaps[0] is the node container; twaps[1] lists the pairs in the order #115 iterates it.
    WebData2Reply {
        clearinghouse_state: parse_clearinghouse_state(ch),
        leading_vaults: leading_vault_entries(vaults),
        total_vault_equity: equity.f(),
        open_orders: orders.list().iter().map(frontend_order).collect(),
        agent_address: opt_addr(agent),
        agent_valid_until: opt_u(until),
        cum_ledger: ledger.f(),
        meta: perp_meta_snapshot(meta),
        asset_ctxs: ctxs.list().iter().map(perp_asset_ctx).collect(),
        server_time: now.u(),
        is_vault: is_vault.u() != 0,
        user: addr20(user),
        twap_states: twaps.list()[1]
            .list()
            .iter()
            .map(|pair| (pair.list()[0].u(), twap_state(&pair.list()[1])))
            .collect(),
        spot_state: parse_spot_state_wire(spot).0,
        spot_asset_ctxs: spot_ctxs.list().iter().map(spot_asset_ctx).collect(),
        opt_out_of_spot_dusting: opt_out.u() != 0,
        perps_at_open_interest_cap: capped.list().iter().map(text).collect(),
    }
}

fn web_data3_reply(v: &V) -> WebData3Reply {
    let [state, dexs] = v.list() else {
        panic!("webData3 {v:?}")
    };
    let [agent, until, ledger, now, is_vault, user, opt_out, dex_abstraction, abstraction] =
        state.list()
    else {
        panic!("webData3 userState {state:?}")
    };
    WebData3Reply {
        user_state: WebData3UserState {
            agent_address: opt_addr(agent),
            agent_valid_until: opt_u(until),
            cum_ledger: ledger.f(),
            server_time: now.u(),
            is_vault: is_vault.u() != 0,
            user: addr20(user),
            opt_out_of_spot_dusting: opt_out.u() != 0,
            dex_abstraction_enabled: opt_u(dex_abstraction).map(|b| b != 0),
            abstraction: SubAccountAbstraction::from_byte(abstraction.u() as u8).unwrap(),
        },
        perp_dex_states: dexs
            .list()
            .iter()
            .map(|dex| {
                let [equity, capped, vaults] = dex.list() else {
                    panic!("perpDexStates row {dex:?}")
                };
                WebData3PerpDexState {
                    total_vault_equity: equity.f(),
                    perps_at_open_interest_cap: capped.list().iter().map(text).collect(),
                    leading_vaults: leading_vault_entries(vaults),
                }
            })
            .collect(),
    }
}

#[test]
fn node115_reply_bodies_match_the_writers() {
    let mut rows = 0;
    for line in REPLIES.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 7, "{line}");
        let (kind, input, status, ctype, body) = (f[0], f[1], f[3], f[5], f[6]);
        assert_eq!((status, ctype), ("200", "application/json"), "{line}");
        let mut i = 0;
        let value = parse(input, &mut i);
        assert_eq!(i, input.len(), "{line}");
        assert_eq!(rust_body(kind, &value), body, "{kind} {input}");
        rows += 1;
    }
    assert_eq!(rows, 293);
}

#[test]
fn node115_escapes_backspace_and_form_feed_by_name() {
    // serde_json's ESCAPE table (slot 0x64e13d8) maps 0x08 and 0x0c to b and f.
    let table = MarginTableSnapshot {
        description: "\u{8}\u{c}\u{1}\u{7f}".into(),
        margin_tiers: vec![],
    };
    assert_eq!(
        table.to_json(),
        "{\"description\":\"\\b\\f\\u0001\u{7f}\",\"marginTiers\":[]}"
    );
}

#[test]
fn settled_outcome_and_question_edge_cases() {
    assert_eq!(settled_outcome_json(None), "null");
    assert_eq!(settled_question_json(None), "null");
    // Service body 0x29738e0 flattens a settledQuestion record with question == None to null.
    assert_eq!(
        settled_question_json(Some(&SettledQuestionSnapshot {
            question: None,
            name: "ignored".into(),
            description: "ignored".into(),
            fallback_outcome: 1,
            named_outcomes: [1, 2].into_iter().collect(),
        })),
        "null"
    );

    // deployerFeeScale skips only +0.0 bits; -0.0 and tiny nonzeros survive as "0.0".
    // settleFraction is always emitted through wire_amount (including -0.0, 0.0, 0.5, 1.0, NaN, +/-inf).
    for (fee, frac, want_fee, want_frac) in [
        (0.0, -0.0, None, "0.0"),
        (-0.0, 0.0, Some("0.0"), "0.0"),
        (1e-12, 0.5, Some("0.0"), "0.5"),
        (0.5, 1.0, Some("0.5"), "1.0"),
        (f64::NAN, f64::INFINITY, Some("NaN"), "inf"),
        (-6e-11, f64::NEG_INFINITY, Some("-0.0000000001"), "-inf"),
    ] {
        let json = settled_outcome_json(Some(&SettledOutcomeSnapshot {
            spec: SettledOutcomeSpec {
                outcome: (1u64 << 32) + 1,
                name: "N".into(),
                description: "D".into(),
                side_specs: [
                    OutcomeSideSpec { name: "Yes".into() },
                    OutcomeSideSpec { name: "No".into() },
                ],
                quote_token: "USDC".into(),
                venue: None,
                deployer_fee_scale: fee,
            },
            settle_fraction: frac,
            details: "ok".into(),
            question: None,
        }));
        assert!(!json.contains(r#""question""#), "{json}");
        assert!(!json.contains(r#""venue""#), "{json}");
        assert!(json.contains(r#""sideSpecs":[{"name":"Yes"},{"name":"No"}]"#), "{json}");
        assert_eq!(json.contains(r#""deployerFeeScale""#), want_fee.is_some(), "{json}");
        if let Some(f) = want_fee {
            assert!(json.contains(&format!(r#""deployerFeeScale":"{f}""#)), "{json}");
        }
        assert!(json.contains(&format!(r#""settleFraction":"{want_frac}""#)), "{json}");
    }

    // namedOutcomes is a BTreeSet<u64>, so unsorted/duplicate inputs emit sorted and unique.
    let sq = settled_question_json(Some(&SettledQuestionSnapshot {
        question: Some(u64::MAX),
        name: "Q".into(),
        description: "D".into(),
        fallback_outcome: (1u64 << 32) + 7,
        named_outcomes: [u64::MAX, 5, 0, 5, (1u64 << 32) + 7].into_iter().collect(),
    }));
    assert_eq!(
        sq,
        r#"{"question":18446744073709551615,"name":"Q","description":"D","fallbackOutcome":4294967303,"namedOutcomes":[0,5,4294967303,18446744073709551615]}"#
    );
}

#[test]
fn borrow_lend_user_and_reserve_edge_cases() {
    // A user without a row is healthy: #115 `0x2a47db0`, RE-012-i11361-empty-reserve-replies.
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    let missing_user = InfoApiServer::new(snap.clone()).handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"borrowLendUserState","user":"0x2222222222222222222222222222222222222222"}"#,
        0.001,
    );
    assert_eq!(missing_user.status, 200);
    assert_eq!(
        missing_user.body,
        r#"{"tokenToState":[],"health":"healthy","healthFactor":null}"#
    );

    // Arm 39: Option<BorrowLendAmount> nulls, u64 tokens > u32::MAX, ring order preserved,
    // all 4 health variants + None, and f64 wire_amount formatting (-0.0, 1.23456789016, NaN, +/-inf, 2^70).
    let wide_tok = (1u64 << 32) + 9;
    let user_state = BorrowLendUserStateSnapshot {
        token_to_state: vec![
            (
                u64::MAX,
                BorrowLendTokenState {
                    borrow: Some(BorrowLendAmount {
                        basis: -0.0,
                        value: 1.23456789016,
                    }),
                    supply: None,
                },
            ),
            (
                wide_tok,
                BorrowLendTokenState {
                    borrow: None,
                    supply: Some(BorrowLendAmount {
                        basis: f64::NAN,
                        value: f64::NEG_INFINITY,
                    }),
                },
            ),
            (
                0,
                BorrowLendTokenState {
                    borrow: None,
                    supply: None,
                },
            ),
        ],
        health: Some(BorrowLendHealth::PartialLiquidatable),
        health_factor: Some(-0.0),
    };
    assert_eq!(
        user_state.to_json(),
        r#"{"tokenToState":[[18446744073709551615,{"borrow":{"basis":"0.0","value":"1.2345678902"},"supply":null}],[4294967305,{"borrow":null,"supply":{"basis":"NaN","value":"-inf"}}],[0,{"borrow":null,"supply":null}]],"health":"partialLiquidatable","healthFactor":"0.0"}"#
    );

    for (h, want) in [
        (Some(BorrowLendHealth::FullLiquidatable), r#""fullLiquidatable""#),
        (Some(BorrowLendHealth::PartialLiquidatable), r#""partialLiquidatable""#),
        (Some(BorrowLendHealth::AtRisk), r#""atRisk""#),
        (Some(BorrowLendHealth::Healthy), r#""healthy""#),
        (None, "null"),
    ] {
        let s = BorrowLendUserStateSnapshot {
            token_to_state: vec![],
            health: h,
            health_factor: Some(f64::INFINITY),
        };
        assert_eq!(
            s.to_json(),
            format!(r#"{{"tokenToState":[],"health":{want},"healthFactor":"inf"}}"#)
        );
    }

    assert_eq!(
        BorrowLendUserStateSnapshot {
            token_to_state: vec![(
                7,
                BorrowLendTokenState {
                    borrow: None,
                    supply: Some(BorrowLendAmount {
                        basis: 2.0_f64.powi(70),
                        value: 1e21,
                    }),
                },
            )],
            health: None,
            health_factor: Some(2.0_f64.powi(70)),
        }
        .to_json(),
        r#"{"tokenToState":[[7,{"borrow":null,"supply":{"basis":"1180591620717411303424.0","value":"1000000000000000000000.0"}}]],"health":null,"healthFactor":"1180591620717411303424.0"}"#
    );

    // Arm 40 & Arm 41: full u64 token keys (> u32::MAX) and Option<Reserve> None -> [tok,null].
    let sample = BorrowLendReserveStateSnapshot {
        borrow_yearly_rate: "0.08".into(),
        supply_yearly_rate: "0.05".into(),
        balance: "1000000.0".into(),
        utilization: Some("0.65".into()),
        oracle_px: None,
        ltv: "0.8".into(),
        total_supplied: Some("2000000.0".into()),
        total_borrowed: None,
    };
    snap.borrow_lend_reserve_states.insert(0, None);
    snap.borrow_lend_reserve_states
        .insert(wide_tok, Some(sample.clone()));
    snap.borrow_lend_reserve_states.insert(u64::MAX, None);
    let mut server = InfoApiServer::new(snap);

    // Single-token Arm 40 lookup: wide u64 Some returns object, stored None and absent are
    // the #115 query error (0x2a40cc0): 500 `null`.
    let r_wide = server.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        format!(r#"{{"type":"borrowLendReserveState","token":{wide_tok}}}"#).as_bytes(),
        0.001,
    );
    assert_eq!(r_wide.status, 200);
    assert_eq!(r_wide.body, borrow_lend_reserve_state_json(Some(&sample)));

    let r_none_entry = server.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"borrowLendReserveState","token":0}"#,
        0.001,
    );
    assert_eq!(r_none_entry.status, 500);
    assert_eq!(r_none_entry.body, "null");

    let r_missing = server.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"borrowLendReserveState","token":42}"#,
        0.001,
    );
    assert_eq!(r_missing.status, 500);
    assert_eq!(r_missing.body, "null");

    // Arm 41 through handler: sorted u64 keys with [tok,null] preserved.
    let r_all = server.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"allBorrowLendReserveStates"}"#,
        0.001,
    );
    assert_eq!(r_all.status, 200);
    assert_eq!(
        r_all.body,
        format!(
            "[[0,null],[{wide_tok},{}],[18446744073709551615,null]]",
            borrow_lend_reserve_state_json(Some(&sample))
        )
    );

    // Arm 41 writer directly preserves unsorted VecDeque ring order as well.
    let ring_body = all_borrow_lend_reserve_states_json([
        (u64::MAX, Some(&sample)),
        (2, None),
        (wide_tok, None),
    ]);
    assert_eq!(
        ring_body,
        format!(
            "[[18446744073709551615,{}],[2,null],[{wide_tok},null]]",
            borrow_lend_reserve_state_json(Some(&sample))
        )
    );
}

#[test]
fn open_orders_and_frontend_open_orders_edge_cases() {
    // Missing user defaults to [] for both openOrders and frontendOpenOrders (including optional dex).
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    let mut empty_srv = InfoApiServer::new(snap.clone());
    for req in [
        br#"{"type":"openOrders","user":"0x2222222222222222222222222222222222222222"}"#.as_slice(),
        br#"{"type":"openOrders","user":"0x2222222222222222222222222222222222222222","dex":""}"#,
        br#"{"type":"frontendOpenOrders","user":"0x2222222222222222222222222222222222222222"}"#,
    ] {
        let reply = empty_srv.handle_post(Ipv4Addr::LOCALHOST.into(), req, 0.001);
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, "[]");
    }
    // A named DEX that the registry does not list is refused before the user lookup
    // (RE-012-i11361-dex-refusals: with no rows all four requests reject a name; 500 null).
    let reply = empty_srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"frontendOpenOrders","user":"0x2222222222222222222222222222222222222222","dex":"xyz"}"#,
        0.001,
    );
    assert_eq!(reply.status, 500);
    assert_eq!(reply.body, "null");

    // Arm 10 & Arm 12 through the same snapshot:
    // - Arm 10 omits reduceOnly when false and omits cloid when None, emits lowercase 32-hex cloid
    //   with leading zeros when Some, uses wire_amount (-0.0, 1.23456789016, 2^70, NaN, +/-inf),
    //   escapes \b/\f by name, and preserves u64::MAX oid/timestamp.
    // - Arm 12 always emits all 16 keys (including reduceOnly:false, tif:null, cloid:null),
    //   all 5 OrderTif variants + None, and recursive multi-level children.
    let cloid_leading_zero = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let grandchild = FrontendOpenOrderSnapshot {
        coin: "ETH".into(),
        side: OrderSide::Sell,
        limit_px: f64::NAN,
        sz: f64::INFINITY,
        oid: 3,
        timestamp: 30,
        trigger_condition: "Price above 2900".into(),
        is_trigger: true,
        trigger_px: f64::NEG_INFINITY,
        children: vec![],
        is_position_tpsl: true,
        reduce_only: true,
        order_type: "Take Profit Limit".into(),
        orig_sz: 2.0_f64.powi(70),
        tif: Some(OrderTif::LiquidationMarket),
        cloid: Some([0u8; 16]),
    };
    let child = FrontendOpenOrderSnapshot {
        coin: "ETH".into(),
        side: OrderSide::Buy,
        limit_px: 2800.0,
        sz: 1.0,
        oid: 2,
        timestamp: 20,
        trigger_condition: "Price below 2800".into(),
        is_trigger: true,
        trigger_px: 2800.0,
        children: vec![grandchild],
        is_position_tpsl: false,
        reduce_only: true,
        order_type: "Stop Limit".into(),
        orig_sz: 1.0,
        tif: Some(OrderTif::FrontendMarket),
        cloid: None,
    };
    let parent = FrontendOpenOrderSnapshot {
        coin: "A\u{8}\u{c}".into(),
        side: OrderSide::Sell,
        limit_px: -0.0,
        sz: 1.23456789016,
        oid: u64::MAX,
        timestamp: u64::MAX,
        trigger_condition: "N/A".into(),
        is_trigger: false,
        trigger_px: -0.0,
        children: vec![child],
        is_position_tpsl: false,
        reduce_only: false,
        order_type: "Limit".into(),
        orig_sz: 2.0_f64.powi(70),
        tif: None,
        cloid: Some(cloid_leading_zero),
    };
    let user = [0x33; 20];
    snap.open_orders.insert(user, vec![parent.clone()]);
    let mut srv = InfoApiServer::new(snap);

    let r_open = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"openOrders","user":"0x3333333333333333333333333333333333333333"}"#,
        0.001,
    );
    assert_eq!(r_open.status, 200);
    assert_eq!(
        r_open.body,
        r#"[{"coin":"A\b\f","side":"A","limitPx":"0.0","sz":"1.2345678902","oid":18446744073709551615,"timestamp":18446744073709551615,"origSz":"1180591620717411303424.0","cloid":"0x000102030405060708090a0b0c0d0e0f"}]"#
    );
    assert!(!r_open.body.contains(r#""reduceOnly""#));

    // Also verify Arm 10 with reduceOnly:true and cloid:None (omits cloid, emits reduceOnly:true).
    let ro_no_cloid = OpenOrderSnapshot {
        coin: "BTC".into(),
        side: OrderSide::Buy,
        limit_px: f64::NAN,
        sz: f64::INFINITY,
        oid: 7,
        timestamp: 0,
        orig_sz: f64::NEG_INFINITY,
        reduce_only: true,
        cloid: None,
    };
    assert_eq!(
        open_orders_json(&[ro_no_cloid]),
        r#"[{"coin":"BTC","side":"B","limitPx":"NaN","sz":"inf","oid":7,"timestamp":0,"origSz":"-inf","reduceOnly":true}]"#
    );

    let r_fe = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"frontendOpenOrders","user":"0x3333333333333333333333333333333333333333"}"#,
        0.001,
    );
    assert_eq!(r_fe.status, 200);
    assert_eq!(
        r_fe.body,
        r#"[{"coin":"A\b\f","side":"A","limitPx":"0.0","sz":"1.2345678902","oid":18446744073709551615,"timestamp":18446744073709551615,"triggerCondition":"N/A","isTrigger":false,"triggerPx":"0.0","children":[{"coin":"ETH","side":"B","limitPx":"2800.0","sz":"1.0","oid":2,"timestamp":20,"triggerCondition":"Price below 2800","isTrigger":true,"triggerPx":"2800.0","children":[{"coin":"ETH","side":"A","limitPx":"NaN","sz":"inf","oid":3,"timestamp":30,"triggerCondition":"Price above 2900","isTrigger":true,"triggerPx":"-inf","children":[],"isPositionTpsl":true,"reduceOnly":true,"orderType":"Take Profit Limit","origSz":"1180591620717411303424.0","tif":"LiquidationMarket","cloid":"0x00000000000000000000000000000000"}],"isPositionTpsl":false,"reduceOnly":true,"orderType":"Stop Limit","origSz":"1.0","tif":"FrontendMarket","cloid":null}],"isPositionTpsl":false,"reduceOnly":false,"orderType":"Limit","origSz":"1180591620717411303424.0","tif":null,"cloid":"0x000102030405060708090a0b0c0d0e0f"}]"#
    );

    // Every OrderTif variant + None emits exact wire tag.
    for (tif, want) in [
        (Some(OrderTif::Alo), r#""Alo""#),
        (Some(OrderTif::Ioc), r#""Ioc""#),
        (Some(OrderTif::Gtc), r#""Gtc""#),
        (Some(OrderTif::FrontendMarket), r#""FrontendMarket""#),
        (Some(OrderTif::LiquidationMarket), r#""LiquidationMarket""#),
        (None, "null"),
    ] {
        let row = FrontendOpenOrderSnapshot {
            tif,
            ..FrontendOpenOrderSnapshot::default()
        };
        let out = frontend_open_orders_json(&[row]);
        assert!(
            out.ends_with(&format!(r#","tif":{want},"cloid":null}}]"#)),
            "tif={tif:?}: {out}"
        );
    }
}

#[test]
fn exchange_status_and_perp_dexs_edge_cases() {
    // Default snapshot emits specialStatuses:null for exchangeStatus and [null] for perpDexs.
    let default_snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1_700_000_000_000);
    let mut default_srv = InfoApiServer::new(default_snap);
    let r_ex_default = default_srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"exchangeStatus"}"#,
        0.001,
    );
    assert_eq!(r_ex_default.status, 200);
    assert_eq!(
        r_ex_default.body,
        r#"{"specialStatuses":null,"time":1700000000000}"#
    );
    let r_pd_default = default_srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"perpDexs"}"#,
        0.001,
    );
    assert_eq!(r_pd_default.status, 200);
    assert_eq!(r_pd_default.body, "[null]");

    // exchangeStatus supports Some([]), Some([...]) with \b/\f escaping, and u64::MAX time.
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, u64::MAX);
    snap.exchange_special_statuses = Some(vec![]);
    let r_ex_empty = InfoApiServer::new(snap.clone()).handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"exchangeStatus"}"#,
        0.001,
    );
    assert_eq!(r_ex_empty.status, 200);
    assert_eq!(
        r_ex_empty.body,
        r#"{"specialStatuses":[],"time":18446744073709551615}"#
    );
    snap.exchange_special_statuses = Some(vec!["a\u{8}\u{c}".into(), "ok".into()]);
    let r_ex_esc = InfoApiServer::new(snap).handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"exchangeStatus"}"#,
        0.001,
    );
    assert_eq!(r_ex_esc.status, 200);
    assert_eq!(
        r_ex_esc.body,
        r#"{"specialStatuses":["a\b\f","ok"],"time":18446744073709551615}"#
    );

    // Every SubDeployerVariant tag 0..=22 matches its exact #115 wire representation.
    let expected_variants = [
        (0, r#"{"hip3Star":"modifyApproval"}"#),
        (1, r#"{"hip3Star":"modifyBackstopLiquidatorApproval"}"#),
        (2, r#"{"hip3Star":"setReduceOnly"}"#),
        (3, r#"{"hip3Star":"cancel"}"#),
        (4, r#"{"hip3Star":"cancelAll"}"#),
        (5, r#"{"hip3Star":"order"}"#),
        (6, r#"{"hip3Star":"sendAsset"}"#),
        (7, r#"{"hip3Star":"setOracle"}"#),
        (8, r#""registerAsset""#),
        (9, r#""setOracle""#),
        (10, r#""insertMarginTable""#),
        (11, r#""setFeeRecipient""#),
        (12, r#""haltTrading""#),
        (13, r#""setMarginTableIds""#),
        (14, r#""setOpenInterestCaps""#),
        (15, r#""setFundingMultipliers""#),
        (16, r#""setMarginModes""#),
        (17, r#""setDeployerFees""#),
        (18, r#""setFundingInterestRates""#),
        (19, r#""disableDex""#),
        (20, r#""setPerpAnnotation""#),
        (21, r#""migrateDexQuoteToken""#),
        (22, r#""setFundingClamps""#),
    ];
    for (tag, want) in expected_variants {
        let mut s = String::new();
        sub_deployer_variant(tag).write_json(&mut s);
        assert_eq!(s, want, "tag={tag}");
    }

    // perpDexs sorts/deduplicates BTreeSet<[u8; 20]> addresses, preserves leading zeros, formats
    // f64 boundaries via wire_amount, escapes \b/\f, and leaves dex_name_refused compatible.
    let addr_hi = [0xff; 20];
    let addr_lo = [0x00; 20];
    let mut addrs = std::collections::BTreeSet::new();
    addrs.insert(addr_hi);
    addrs.insert(addr_lo);
    addrs.insert(addr_hi);
    let dex = PerpDexSnapshot {
        name: "x\u{8}\u{c}".into(),
        full_name: "Full\u{8}\u{c}".into(),
        deployer: addr_lo,
        oracle_updater: Some(addr_hi),
        fee_recipient: None,
        asset_to_streaming_oi_cap: vec![("c".into(), -0.0)],
        sub_deployers: vec![(
            SubDeployerVariant::Hip3Star(Hip3StarSubDeployerVariant::Order),
            addrs,
        )],
        asset_to_funding_multiplier: vec![("c".into(), f64::NAN)],
        asset_to_funding_interest_rate: vec![("c".into(), f64::INFINITY)],
        asset_to_funding_clamp: vec![("c".into(), f64::NEG_INFINITY)],
    };
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snap.perp_dexs = vec![String::new(), "xyz".into()];
    snap.perp_dex_entries = vec![None, Some(dex)];
    let mut srv = InfoApiServer::new(snap);
    let r_pd = srv.handle_post(Ipv4Addr::LOCALHOST.into(), br#"{"type":"perpDexs"}"#, 0.001);
    assert_eq!(r_pd.status, 200);
    assert_eq!(
        r_pd.body,
        r#"[null,{"name":"x\b\f","fullName":"Full\b\f","deployer":"0x0000000000000000000000000000000000000000","oracleUpdater":"0xffffffffffffffffffffffffffffffffffffffff","feeRecipient":null,"assetToStreamingOiCap":[["c","0.0"]],"subDeployers":[[{"hip3Star":"order"},["0x0000000000000000000000000000000000000000","0xffffffffffffffffffffffffffffffffffffffff"]]],"assetToFundingMultiplier":[["c","NaN"]],"assetToFundingInterestRate":[["c","inf"]],"assetToFundingClamp":[["c","-inf"]]}]"#
    );
    // Existing dex_name_refused still consults snap.perp_dexs cleanly (registered "xyz" passes,
    // unknown "nope" returns 500).
    let r_ok_dex = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"clearinghouseState","user":"0x1111111111111111111111111111111111111111","dex":"xyz"}"#,
        0.001,
    );
    assert_eq!(r_ok_dex.status, 200);
    let r_bad_dex = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"clearinghouseState","user":"0x1111111111111111111111111111111111111111","dex":"nope"}"#,
        0.001,
    );
    assert_eq!(r_bad_dex.status, 500);
}

#[test]
fn outcome_meta_star_vaults_agents_edge_cases() {
    // 1. All 5 OutcomeSubDeployerVariant tags 0..=4 match #115 jump table 0x641f54.
    let expected_outcome_variants = [
        (0, "registerAndAssociateNamedOutcomeFromTemplate"),
        (1, "registerQuestionFromTemplate"),
        (2, "registerStandaloneOutcomeFromTemplate"),
        (3, "settleOutcome"),
        (4, "settleQuestion"),
    ];
    for (tag, want) in expected_outcome_variants {
        assert_eq!(outcome_sub_deployer_variant(tag).as_wire_str(), want);
    }

    // 2. outcomeMeta: u64 IDs > u32::MAX, BTreeSet<u64> dedup/sorting on namedOutcomes &
    //    settledNamedOutcomes, deactivated omitted when false / emitted when true, and
    //    subDeployers address-set (BTreeSet<[u8; 20]>) sorting/dedup.
    let a_lo = [0x00; 20];
    let a_hi = [0xff; 20];
    let wide_id = (1u64 << 32) + 77;
    let meta = OutcomeMetaSnapshot {
        outcomes: vec![OutcomeSpecEntry {
            outcome: wide_id,
            name: "n\u{8}\u{c}".into(),
            description: "d".into(),
            side_specs: [
                OutcomeSideSpec { name: "Y".into() },
                OutcomeSideSpec { name: "N".into() },
            ],
            quote_token: "USDC".into(),
            venue: None,
            deployer_fee_scale: -0.0,
        }],
        questions: vec![OutcomeQuestionEntry {
            question: wide_id,
            name: "q".into(),
            description: "".into(),
            fallback_outcome: u64::MAX,
            named_outcomes: [u64::MAX, 2, wide_id, 2].into_iter().collect(),
            settled_named_outcomes: [wide_id, 1, 1].into_iter().collect(),
        }],
        deployers: vec![
            OutcomeDeployerEntry {
                deployer: a_lo,
                venue: "off".into(),
                deactivated: false,
                sub_deployers: vec![(
                    OutcomeSubDeployerVariant::SettleOutcome,
                    [a_hi, a_lo, a_hi].into_iter().collect(),
                )],
            },
            OutcomeDeployerEntry {
                deployer: a_hi,
                venue: "on".into(),
                deactivated: true,
                sub_deployers: vec![],
            },
        ],
        fee_scale: 0.0,
    };
    assert_eq!(
        meta.to_json(),
        r#"{"outcomes":[{"outcome":4294967373,"name":"n\b\f","description":"d","sideSpecs":[{"name":"Y"},{"name":"N"}],"quoteToken":"USDC","deployerFeeScale":"0.0"}],"questions":[{"question":4294967373,"name":"q","description":"","fallbackOutcome":18446744073709551615,"namedOutcomes":[2,4294967373,18446744073709551615],"settledNamedOutcomes":[1,4294967373]}],"deployers":[{"deployer":"0x0000000000000000000000000000000000000000","venue":"off","subDeployers":[["settleOutcome",["0x0000000000000000000000000000000000000000","0xffffffffffffffffffffffffffffffffffffffff"]]]},{"deployer":"0xffffffffffffffffffffffffffffffffffffffff","venue":"on","deactivated":true,"subDeployers":[]}]}"#
    );

    // 3. userStarState: default empty, None -> null, Some -> 2-field object, and \b/\f escaping.
    let user = [0x11; 20];
    let user_hex = format!("0x{}", "11".repeat(20));
    let default_srv = InfoApiServer::new(InfoStateSnapshot::new(ChainName::Mainnet, 1, 1));
    let mut srv = default_srv;
    let r_empty = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        format!(r#"{{"type":"userStarState","user":"{user_hex}"}}"#).as_bytes(),
        0.001,
    );
    assert_eq!(r_empty.status, 200);
    assert_eq!(r_empty.body, r#"{"dexToState":[]}"#);

    srv.snapshot.user_star_states.insert(
        user,
        UserStarStateSnapshot {
            dex_to_state: vec![
                ("".into(), None),
                (
                    "x\u{8}\u{c}".into(),
                    Some(UserStarDexState {
                        is_reduce_only: true,
                        is_backstop_liquidator_deposit_allowed: true,
                    }),
                ),
            ],
        },
    );
    let r_star = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        format!(r#"{{"type":"userStarState","user":"{user_hex}"}}"#).as_bytes(),
        0.001,
    );
    assert_eq!(r_star.status, 200);
    assert_eq!(
        r_star.body,
        r#"{"dexToState":[["",null],["x\b\f",{"isReduceOnly":true,"isBackstopLiquidatorDepositAllowed":true}]]}"#
    );

    // 4. leadingVaults: filters out closed vaults and other leaders, preserves order & escaping.
    srv.snapshot.vaults = Some(vec![
        VaultSnapshot {
            name: "Open\u{8}\u{c}".into(),
            vault_address: a_lo,
            leader: user,
            is_closed: false,
            relationship: VaultRelationship::Normal,
            create_time_millis: 1,
            equity: 100,
        },
        VaultSnapshot {
            name: "Closed".into(),
            vault_address: a_hi,
            leader: user,
            is_closed: true,
            relationship: VaultRelationship::Normal,
            create_time_millis: 2,
            equity: 0,
        },
        VaultSnapshot {
            name: "OtherLeader".into(),
            vault_address: [0x22; 20],
            leader: a_hi,
            is_closed: false,
            relationship: VaultRelationship::Normal,
            create_time_millis: 3,
            equity: 50,
        },
        VaultSnapshot {
            name: "SecondOpen".into(),
            vault_address: [0x33; 20],
            leader: user,
            is_closed: false,
            relationship: VaultRelationship::Normal,
            create_time_millis: 4,
            equity: 25,
        },
    ]);
    let r_lv = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        format!(r#"{{"type":"leadingVaults","user":"{user_hex}"}}"#).as_bytes(),
        0.001,
    );
    assert_eq!(r_lv.status, 200);
    assert_eq!(
        r_lv.body,
        r#"[{"address":"0x0000000000000000000000000000000000000000","name":"Open\b\f"},{"address":"0x3333333333333333333333333333333333333333","name":"SecondOpen"}]"#
    );

    // 5. extraAgents: standalone writer supports None / 0 / u64::MAX / \b\f; handler preserves
    //    ExtraAgentSnapshot calendar conversion (1970-01-01 + 1s + 234ms => 1234, packed_date=0 => null).
    assert_eq!(
        extra_agents_json(&[
            ExtraAgentEntry {
                name: "zero".into(),
                address: [0x22; 20],
                valid_until: Some(0),
            },
            ExtraAgentEntry {
                name: "a\u{8}\u{c}".into(),
                address: a_lo,
                valid_until: Some(u64::MAX),
            },
            ExtraAgentEntry {
                name: "b".into(),
                address: a_hi,
                valid_until: None,
            },
        ]),
        r#"[{"name":"zero","address":"0x2222222222222222222222222222222222222222","validUntil":0},{"name":"a\b\f","address":"0x0000000000000000000000000000000000000000","validUntil":18446744073709551615},{"name":"b","address":"0xffffffffffffffffffffffffffffffffffffffff","validUntil":null}]"#
    );
    // packed_date: year=1970 (1970 << 13), ordinal=1 (1 << 4), flags=0 => 1970-01-01 (day 0).
    srv.snapshot.extra_agents.insert(
        user,
        vec![
            ExtraAgentSnapshot {
                name: "bot\u{8}\u{c}".into(),
                address: a_lo,
                packed_date: (1970 << 13) | (1 << 4),
                seconds: 1,
                nanoseconds: 234_999_999,
            },
            ExtraAgentSnapshot {
                name: "none".into(),
                address: a_hi,
                packed_date: 0,
                seconds: 99,
                nanoseconds: 99,
            },
        ],
    );
    let r_ea = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        format!(r#"{{"type":"extraAgents","user":"{user_hex}"}}"#).as_bytes(),
        0.001,
    );
    assert_eq!(r_ea.status, 200);
    assert_eq!(
        r_ea.body,
        r#"[{"name":"bot\b\f","address":"0x0000000000000000000000000000000000000000","validUntil":1234},{"name":"none","address":"0xffffffffffffffffffffffffffffffffffffffff","validUntil":null}]"#
    );
}

#[test]
fn meta_all_perp_metas_spot_meta_and_concise_annotations_edge_cases() {
    // 1. WireDateTime matches #115 chrono::NaiveDateTime formatting across year ranges, fractions, and leap seconds.
    assert_eq!(WireDateTime::from_ymd_hms(2025, 3, 15, 12, 34, 56).to_string(), "2025-03-15T12:34:56");
    assert_eq!(WireDateTime::new(2024, 2, 29, 0, 0, 0, 123_000_000).format_iso(), "2024-02-29T00:00:00.123");
    assert_eq!(WireDateTime::new(0, 1, 1, 0, 0, 0, 456_000).format_iso(), "0000-01-01T00:00:00.000456");
    assert_eq!(WireDateTime::new(-1, 12, 31, 23, 59, 59, 789).format_iso(), "-0001-12-31T23:59:59.000000789");
    assert_eq!(WireDateTime::new(10000, 6, 15, 8, 9, 10, 1_000_000_000).format_iso(), "+10000-06-15T08:09:11");
    assert_eq!(WireDateTime::new(2026, 12, 31, 23, 59, 59, 1_500_000_000).format_iso(), "2026-12-31T23:59:60.500");

    // 2. meta & allPerpMetas: backwards-compatible perp_meta_json, \b/\f escaping via json_quote,
    //    all_perp_metas=None falls back to [primary], Some(vec) serves multi-DEX snapshots.
    let entry = PerpMetaEntry {
        name: "A\u{8}\u{c}".into(),
        sz_decimals: 3,
        max_leverage: 20,
        margin_table_id: 9,
        only_isolated: true,
        is_delisted: false,
        margin_mode: PerpMarginMode::NoCross,
        growth_mode: PerpGrowthMode::Enabled,
        last_fee_scale_change_time: Some(WireDateTime::from_ymd_hms(2025, 1, 2, 3, 4, 5)),
        deployer_fee_scale: Some(-0.0),
    };
    assert_eq!(
        perp_meta_json(std::slice::from_ref(&entry), 7),
        r#"{"universe":[{"szDecimals":3,"name":"A\b\f","maxLeverage":20,"marginTableId":9,"onlyIsolated":true,"marginMode":"noCross","growthMode":"enabled","lastFeeScaleChangeTime":"2025-01-02T03:04:05","deployerFeeScale":"0.0"}],"collateralToken":7}"#
    );
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snap.perp_universe = vec![entry];
    snap.perp_collateral_token = 7;
    let mut srv = InfoApiServer::new(snap);
    let r_all_fallback = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"allPerpMetas"}"#,
        0.001,
    );
    assert_eq!(r_all_fallback.status, 200);
    assert_eq!(
        r_all_fallback.body,
        r#"[{"universe":[{"szDecimals":3,"name":"A\b\f","maxLeverage":20,"marginTableId":9,"onlyIsolated":true,"marginMode":"noCross","growthMode":"enabled","lastFeeScaleChangeTime":"2025-01-02T03:04:05","deployerFeeScale":"0.0"}],"collateralToken":7}]"#
    );
    srv.snapshot.all_perp_metas = Some(Vec::new());
    let r_all_empty = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"allPerpMetas"}"#,
        0.001,
    );
    assert_eq!((r_all_empty.status, r_all_empty.body.as_str()), (200, "[]"));
    srv.snapshot.all_perp_metas = Some(vec![
        PerpMetaSnapshot {
            universe: Vec::new(),
            margin_tables: Vec::new(),
            collateral_token: 0,
        },
        PerpMetaSnapshot {
            universe: vec![PerpMetaEntry {
                name: "xyz:SOL".into(),
                sz_decimals: 2,
                max_leverage: 10,
                margin_table_id: 4,
                margin_mode: PerpMarginMode::StrictIsolated,
                growth_mode: PerpGrowthMode::Blocked,
                ..PerpMetaEntry::default()
            }],
            margin_tables: vec![(
                4,
                MarginTableSnapshot {
                    description: "iso".into(),
                    margin_tiers: vec![MarginTierEntry {
                        lower_bound: "0.0".into(),
                        max_leverage: 10,
                    }],
                },
            )],
            collateral_token: (1u64 << 32) + 1,
        },
    ]);
    let r_all_multi = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"allPerpMetas"}"#,
        0.001,
    );
    assert_eq!(r_all_multi.status, 200);
    assert_eq!(
        r_all_multi.body,
        r#"[{"universe":[],"collateralToken":0},{"universe":[{"szDecimals":2,"name":"xyz:SOL","maxLeverage":10,"marginTableId":4,"marginMode":"strictIsolated","growthMode":"blocked"}],"marginTables":[[4,{"description":"iso","marginTiers":[{"lowerBound":"0.0","maxLeverage":10}]}]],"collateralToken":4294967297}]"#
    );

    // 3. spotMeta: includeDebugDetails false/null/absent strips debugDetails; true includes it;
    //    mistyped includeDebugDetails returns 422; None snapshot falls back to spot_meta_json.
    srv.snapshot.spot_meta_json = r#"{"universe":[],"tokens":[]}"#.into();
    let r_spot_fallback = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"spotMeta"}"#,
        0.001,
    );
    assert_eq!(
        (r_spot_fallback.status, r_spot_fallback.body.as_str()),
        (200, r#"{"universe":[],"tokens":[]}"#)
    );
    srv.snapshot.spot_meta = Some(SpotMetaSnapshot {
        universe: vec![SpotMarketSnapshot {
            tokens: [1, 0],
            name: "P\u{8}\u{c}/USDC".into(),
            index: 0,
            is_canonical: true,
        }],
        tokens: vec![SpotTokenSnapshot {
            name: "T\u{8}\u{c}".into(),
            sz_decimals: 2,
            wei_decimals: 6,
            index: (1u64 << 32) + 5,
            token_id: [0x01; 16],
            is_canonical: false,
            evm_contract: Some(EvmContract {
                address: [0xaa; 20],
                extra_wei_decimals: -12,
            }),
            full_name: Some("Full\u{8}\u{c}".into()),
            deployer_trading_fee_share: 0.25,
            deployer_label: Some("lbl\u{8}\u{c}".into()),
            debug_details: Some(SpotTokenDebugDetails {
                deployer: Some([0xbb; 20]),
                deploy_time: WireDateTime::new(2025, 4, 5, 6, 7, 8, 500_000_000),
            }),
        }],
    });
    for req in [
        br#"{"type":"spotMeta"}"#.as_slice(),
        br#"{"type":"spotMeta","includeDebugDetails":false}"#.as_slice(),
    ] {
        let r = srv.handle_post(Ipv4Addr::LOCALHOST.into(), req, 0.001);
        assert_eq!(r.status, 200);
        assert!(!r.body.contains("debugDetails"), "{}", r.body);
        assert!(r.body.contains(r#""evm_extra_wei_decimals":-12"#), "{}", r.body);
        assert!(r.body.contains(r#""deployerLabel":"lbl\b\f""#), "{}", r.body);
    }
    let r_spot_debug = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"spotMeta","includeDebugDetails":true}"#,
        0.001,
    );
    assert_eq!(r_spot_debug.status, 200);
    assert!(
        r_spot_debug.body.contains(
            r#""debugDetails":{"deployer":"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","deployTime":"2025-04-05T06:07:08.500"}"#
        ),
        "{}",
        r_spot_debug.body
    );
    for req in [
        br#"{"type":"spotMeta","includeDebugDetails":null}"#.as_slice(),
        br#"{"type":"spotMeta","includeDebugDetails":"yes"}"#,
    ] {
        let r_spot_bad = srv.handle_post(Ipv4Addr::LOCALHOST.into(), req, 0.001);
        assert_eq!(r_spot_bad.status, 422);
    }

    // 4. tokenConciseAnnotations & tokenAnnotation preserve u64 keys > u32::MAX and hidden_tokens filtering.
    let wide_keep = (1u64 << 32) + 7;
    let wide_hide = (1u64 << 32) + 8;
    srv.snapshot.token_annotations.insert(
        wide_keep,
        AssetAnnotationSnapshot {
            category: "c\u{8}\u{c}".into(),
            description: "d\u{8}\u{c}".into(),
            display_name: Some("Wide\u{8}\u{c}".into()),
            keywords: vec!["k\u{8}\u{c}".into()],
        },
    );
    srv.snapshot.token_annotations.insert(
        wide_hide,
        AssetAnnotationSnapshot {
            category: "hidden".into(),
            description: "hidden".into(),
            display_name: None,
            keywords: Vec::new(),
        },
    );
    srv.snapshot.token_annotations.insert(
        u64::MAX,
        AssetAnnotationSnapshot {
            category: "max".into(),
            description: String::new(),
            display_name: None,
            keywords: Vec::new(),
        },
    );
    srv.snapshot.hidden_tokens.insert(wide_hide);
    let r_tca = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        br#"{"type":"tokenConciseAnnotations"}"#,
        0.001,
    );
    assert_eq!(r_tca.status, 200);
    assert_eq!(
        r_tca.body,
        r#"[[4294967303,{"category":"c\b\f","displayName":"Wide\b\f","keywords":["k\b\f"]}],[18446744073709551615,{"category":"max"}]]"#
    );
    let r_ta_keep = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        format!(r#"{{"type":"tokenAnnotation","token":{wide_keep}}}"#).as_bytes(),
        0.001,
    );
    assert_eq!(r_ta_keep.status, 200);
    assert_eq!(
        r_ta_keep.body,
        r#"{"category":"c\b\f","description":"d\b\f","displayName":"Wide\b\f","keywords":["k\b\f"]}"#
    );
    let r_ta_hide = srv.handle_post(
        Ipv4Addr::LOCALHOST.into(),
        format!(r#"{{"type":"tokenAnnotation","token":{wide_hide}}}"#).as_bytes(),
        0.001,
    );
    assert_eq!((r_ta_hide.status, r_ta_hide.body.as_str()), (200, "null"));
}

#[test]
fn clearinghouse_spot_active_vault_subaccounts_and_user_fees_edge_cases() {
    // 1. clearinghouseState: verbatim #115 wire serializer preserves szi == 0.0 and -0.0 rows,
    //    while clearinghouse_state_json applies the 0x2c7fd9d producer filter.
    let zero_pos = |coin: &str, szi: f64| AssetPositionSnapshot {
        coin: coin.into(),
        values: PositionValues {
            signed_size: szi,
            position_value: 0.0,
            unrealized_pnl: 0.0,
            entry_price: None,
        },
        leverage: ActiveLeverage::Cross { value: 5 },
        return_on_equity: 0.0,
        liquidation_price: None,
        margin_used: 0.0,
        max_leverage: 20,
        funding_all_time: 0.0,
        funding_since_open: 0.0,
        funding_since_change: 0.0,
    };
    let ch = ClearinghouseStateReply {
        margin_summary: MarginSummaryReply {
            account_value: "10.0".into(),
            total_ntl_pos: "0.0".into(),
            total_raw_usd: "10.0".into(),
            total_margin_used: "0.0".into(),
        },
        cross_margin_summary: MarginSummaryReply {
            account_value: "10.0".into(),
            total_ntl_pos: "0.0".into(),
            total_raw_usd: "10.0".into(),
            total_margin_used: "0.0".into(),
        },
        cross_maintenance_margin_used: "0.0".into(),
        withdrawable: "10.0".into(),
        asset_positions: vec![zero_pos("A\u{8}\u{c}", 0.0), zero_pos("B", -0.0)],
        time: 123,
    };
    let wire = clearinghouse_state_wire_json(&ch);
    assert!(wire.contains(r#""coin":"A\b\f","szi":"0.0""#), "{wire}");
    assert!(wire.contains(r#""coin":"B","szi":"0.0""#), "{wire}");
    let filtered = clearinghouse_state_json(&ch);
    assert!(filtered.contains(r#""assetPositions":[],"time":123}"#), "{filtered}");

    // 2. spotClearinghouseState: SpotStateWireReply preserves unsorted VecDeque ring order
    //    (unlike SpotStateReply's BTreeMap), omits absent maps, emits [] for present-empty maps,
    //    and escapes \b/\f in coin and escrow names.
    let sp_ring = SpotStateWireReply {
        portfolio_margin_enabled: true,
        balances: vec![BalanceReply {
            coin: "C\u{8}\u{c}".into(),
            token: Some(u64::MAX),
            total: "1.0".into(),
            hold: "0.0".into(),
            entry_ntl: "0.0".into(),
            spot_hold: Some("0.5".into()),
            ltv: None,
            borrowed: Some("0.1".into()),
            supplied: None,
        }],
        evm_escrows: vec![EvmEscrowReply {
            coin: "E\u{8}\u{c}".into(),
            token: 0,
            total: "2.0".into(),
        }],
        portfolio_margin_ratio: Some("0.25".into()),
        token_to_portfolio_borrow_ratio: Some(vec![(u64::MAX, "0.9".into()), (2, "0.1".into())]),
        token_to_portfolio_supply_ratio: Some(Vec::new()),
        token_to_available_after_maintenance: None,
    };
    let sp_json = spot_clearinghouse_state_wire_json(&sp_ring);
    assert_eq!(
        sp_json,
        r#"{"portfolioMarginEnabled":true,"balances":[{"coin":"C\b\f","token":18446744073709551615,"total":"1.0","hold":"0.0","entryNtl":"0.0","spotHold":"0.5","borrowed":"0.1"}],"evmEscrows":[{"coin":"E\b\f","token":0,"total":"2.0"}],"portfolioMarginRatio":"0.25","tokenToPortfolioBorrowRatio":[[18446744073709551615,"0.9"],[2,"0.1"]],"tokenToPortfolioSupplyRatio":[]}"#
    );
    assert_ne!(spot_wire_to_btree(&sp_ring).to_json(), sp_json);

    // 3. subAccounts2 preserves ring dex order and omits Default (0) abstraction while emitting 1..=4.
    let sub2 = vec![
        SubAccount2Entry {
            name: "n\u{8}\u{c}".into(),
            sub_account_user: [0x01; 20],
            master: [0x02; 20],
            dex_to_clearinghouse_state: vec![
                ("zzz".into(), ClearinghouseStateReply::default()),
                ("aaa".into(), ClearinghouseStateReply::default()),
            ],
            spot_state: SpotStateReply::default(),
            abstraction: SubAccountAbstraction::Default,
        },
        SubAccount2Entry {
            name: "d".into(),
            sub_account_user: [0x03; 20],
            master: [0x02; 20],
            dex_to_clearinghouse_state: Vec::new(),
            spot_state: SpotStateReply::default(),
            abstraction: SubAccountAbstraction::Disabled,
        },
        SubAccount2Entry {
            name: "x".into(),
            sub_account_user: [0x04; 20],
            master: [0x02; 20],
            dex_to_clearinghouse_state: Vec::new(),
            spot_state: SpotStateReply::default(),
            abstraction: SubAccountAbstraction::DexAbstraction,
        },
        SubAccount2Entry {
            name: "p".into(),
            sub_account_user: [0x05; 20],
            master: [0x02; 20],
            dex_to_clearinghouse_state: Vec::new(),
            spot_state: SpotStateReply::default(),
            abstraction: SubAccountAbstraction::PortfolioMargin,
        },
        SubAccount2Entry {
            name: "u".into(),
            sub_account_user: [0x06; 20],
            master: [0x02; 20],
            dex_to_clearinghouse_state: Vec::new(),
            spot_state: SpotStateReply::default(),
            abstraction: SubAccountAbstraction::UnifiedAccount,
        },
    ];
    let sub2_json = sub_accounts2_json(Some(&sub2));
    assert!(sub2_json.contains(r#"[{"name":"n\b\f","#), "{sub2_json}");
    assert!(
        sub2_json.find(r#"["zzz","#).unwrap() < sub2_json.find(r#"["aaa","#).unwrap(),
        "{sub2_json}"
    );
    assert_eq!(sub2_json.matches(r#""abstraction":"#).count(), 4);
    for wire in ["disabled", "dexAbstraction", "portfolioMargin", "unifiedAccount"] {
        assert!(
            sub2_json.contains(&format!(r#","abstraction":"{wire}"}}"#)),
            "missing {wire} in {sub2_json}"
        );
    }
    assert!(sub2_json.ends_with(r#","abstraction":"unifiedAccount"}]"#));
}
