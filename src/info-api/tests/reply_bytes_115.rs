//! RE-015 #3921: complete reply bodies of node #115 against the info-api writers.
//!
//! `replies.tsv` holds the status, Content-Type and body that the #115 reply
//! selector `0x2f00c30` produces for 64 replies over 14 arms, interpreted from
//! the pinned ELF by
//! `research/work-items/RE-015-i3921-info-reply-bytes-115/verify.py`. Every
//! function below the selector ran from #115 bytes, including the f64 text
//! helper `0x44a61d0` and serde_json's string escaper `0x2ecabd0`; only the
//! allocator and libc memory calls were served. Each row is rebuilt here from
//! the same input and written by the crate's writer for that reply.
use info_api::response::extended::{
    delegations_json, deploy_auction_status_json, multisig_signers_json, user_vault_equities_json,
    votes_json, DelegationEntry, DeployAuctionStatusSnapshot, GovernanceVoteEntry,
    perp_dex_limits_json, MarginTableSnapshot, MarginTierEntry, MultiSigSignersSnapshot,
    OutcomeDeployerLimitsSnapshot, PerpDexLimitsSnapshot, PerpDexStatusSnapshot,
    validator_l1_votes_json, ValidatorL1VoteAction, ValidatorL1VoteEntry, UserRateLimitSnapshot, UserVaultEquityEntry, VoteChoice,
};
use info_api::response::{wire_amount, DelegatorSummary};

const REPLIES: &str =
    include_str!("../../../research/work-items/RE-015-i3921-info-reply-bytes-115/replies.tsv");

/// One value of the packet's input notation: `[..]` list, `f<16 hex>` f64
/// bits, `h<hex>` bytes, `a<hex>` address or id, `-` none, else an unsigned integer.
#[derive(Clone, Debug)]
enum V {
    List(Vec<V>),
    F(f64),
    Bytes(Vec<u8>),
    Addr(Vec<u8>),
    None,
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
        b'-' => V::None,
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
        other => panic!("unknown reply kind {other}"),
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
    assert_eq!(rows, 64);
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
