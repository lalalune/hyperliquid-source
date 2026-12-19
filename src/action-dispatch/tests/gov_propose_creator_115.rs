//! RE-010 #3924. The proposal creator behind slot 0x64e5bd0 against interpreted node #115.
//!
//! Reads `research/work-items/RE-010-node115-gov-propose-creator/cases.tsv`. Each row was derived by
//! interpreting 0x3c348b0 of node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
//! in `tools/x86_115.py`, with the three chrono time callees and the deque binary search run as #115
//! code and the stake sum, the per-user counter and the map insert stubbed. The first test checks the
//! staking crate's creator gate on every row that returns; the second runs arm 49 of the dispatcher on
//! every row the entry handler 0x2484830 lets through (modes 0..2, title up to 100 bytes, description up
//! to 1,000 bytes) and requires the node's tag and, on success, the stored record.
use action_dispatch::{
    action_wire::Address,
    aliases::{AliasTable, Overrides},
    checks::TradingState,
    governance::{Proposal, ProposalSupply},
    selection::{
        ActionView, Admission,
        DispatchError::{self, Rejected},
        HandlerContext, HandlerResult,
    },
    set_referrer::Moment,
};
use node115_staking::{
    validate_proposal_creation, JailingTime, ProposalKind, StakingChain, UserDelegation,
};
use std::collections::{BTreeMap, BTreeSet};

const USER: Address = [1; 20];
const OTHER: Address = [3; 20];
const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-gov-propose-creator/cases.tsv");
const KINDS: [ProposalKind; 4] = [
    ProposalKind::Kind0,
    ProposalKind::Kind1,
    ProposalKind::Kind2,
    ProposalKind::Kind3,
];

fn unexpected(va: u64, _: &[u8]) -> Result<usize, DispatchError> {
    panic!("unexpected resolver {va:#x}")
}

struct Row<'a> {
    name: &'a str,
    mode: u8,
    category: u8,
    title: usize,
    desc: usize,
    stake: u64,
    base: u64,
    exists: bool,
    count: usize,
    now: JailingTime,
    reply: &'a str,
    record: BTreeMap<&'a str, &'a str>,
}

fn time(s: &str) -> JailingTime {
    let p: Vec<&str> = s.split('/').collect();
    JailingTime::new(p[0].parse().unwrap(), p[1].parse().unwrap(), p[2].parse().unwrap())
}

fn parse(line: &str) -> Row<'_> {
    let c: Vec<&str> = line.split('\t').collect();
    assert_eq!(c.len(), 16, "{line}");
    let record = if c[14] == "-" {
        BTreeMap::new()
    } else {
        c[14].split(',').map(|kv| kv.split_once('=').unwrap()).collect()
    };
    Row {
        name: c[0],
        mode: c[1].parse().unwrap(),
        category: c[2].parse().unwrap(),
        title: c[3].parse().unwrap(),
        desc: c[4].parse().unwrap(),
        stake: c[5].parse().unwrap(),
        base: c[6].parse().unwrap(),
        exists: c[7].ends_with("hit"),
        count: c[8].parse().unwrap(),
        now: time(c[9]),
        reply: c[10],
        record,
    }
}

fn code(reply: &str) -> u16 {
    u16::from_str_radix(reply.trim_start_matches("0x"), 16).unwrap()
}

fn rows() -> Vec<Row<'static>> {
    let mut lines = CASES.lines();
    assert!(lines.next().unwrap().starts_with("scenario\tmode\tcategory\t"));
    let rows: Vec<Row> = lines.map(parse).collect();
    assert_eq!(rows.len(), 55);
    rows
}

/// The record fields the node passed to the map insert 0x3cd9ee0.
fn expect_record(row: &Row, p: &Proposal) {
    let r = &row.record;
    assert_eq!(r["key"], "id", "{}", row.name);
    assert_eq!(r["user"], "caller", "{}", row.name);
    assert_eq!(r["votes"], "0/8/0/0", "{}", row.name);
    let len = |f: &str| r[f].split('/').nth(1).unwrap().parse::<usize>().unwrap();
    assert_eq!(
        (p.title.len(), p.description.len()),
        (len("title"), len("desc")),
        "{}",
        row.name
    );
    assert_eq!(p.proposer, USER, "{}", row.name);
    assert!(p.votes.is_empty(), "{}", row.name);
    assert_eq!(p.threshold, r["quorum"].parse::<u64>().unwrap(), "{}", row.name);
    assert_eq!(p.end_time, time(r["end"]), "{}", row.name);
    assert_eq!(p.kind as u8, r["category"].parse::<u8>().unwrap(), "{}", row.name);
}

#[test]
fn staking_creator_gate_agrees_with_interpreted_creator() {
    let mut checked = 0;
    for row in rows() {
        if row.reply.starts_with("panic@") {
            // count > map length trips the inlined `filter(..).count()` bound check; unreachable.
            assert_eq!(row.name, "count_above_len");
            continue;
        }
        let chain = [
            StakingChain::Local,
            StakingChain::Sandbox,
            StakingChain::Testnet,
            StakingChain::Mainnet,
        ][row.mode as usize];
        let kind = KINDS[row.category as usize];
        let got = validate_proposal_creation(
            chain,
            row.now,
            &"t".repeat(row.title),
            &"d".repeat(row.desc),
            row.stake,
            row.exists,
            row.count,
            kind.long_window(),
        );
        if row.reply == "0x1a2" {
            // chrono's checked add falls back to 0x4679d0, the last representable instant.
            let end = got.unwrap().min(JailingTime::new(95_745_399, 86_399, 999_999_999));
            assert_eq!(end, time(row.record["end"]), "{}", row.name);
            assert_eq!(
                kind.quorum(row.base),
                row.record["quorum"].parse::<u64>().unwrap(),
                "{}",
                row.name
            );
        } else {
            assert_eq!(got.map_err(|e| e.native_tag()), Err(code(row.reply)), "{}", row.name);
        }
        checked += 1;
    }
    assert_eq!(checked, 54);
}

fn propose(
    accounts: &mut action_dispatch::accounts::AccountState,
    context: &HandlerContext,
    title: &str,
    desc: &str,
    category: u8,
) -> Result<HandlerResult<()>, DispatchError> {
    let overrides = BTreeMap::new();
    let restricted = BTreeSet::new();
    let selector = Default::default();
    let mut state = TradingState::default();
    let mut gate = Admission {
        overrides: Overrides::Tree(&overrides),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0, 0],
        },
        restricted: &restricted,
        selector: &selector,
        state: &mut state,
        accounts,
    };
    let mut d = [0u8; 0x62];
    d[..8].copy_from_slice(&(0x86u64 + 49).to_le_bytes());
    d[0x18..0x20].copy_from_slice(&(title.len() as u64).to_le_bytes());
    d[0x30..0x38].copy_from_slice(&(desc.len() as u64).to_le_bytes());
    d[0x61] = category;
    let action = ActionView {
        strings: &[(8, title.as_bytes()), (0x20, desc.as_bytes())],
        ..ActionView::inline(&d)
    };
    gate.handle(action, USER, context, unexpected, |_| ())
}

#[test]
fn gov_propose_arm_agrees_with_interpreted_creator() {
    let mut checked = 0;
    for row in rows() {
        // The entry handler answers these before the creator (RE-010-node115-gov-propose-entry).
        if row.mode == 3 || row.title > 100 || row.desc > 1000 || row.reply.starts_with("panic@") {
            continue;
        }
        let mut accounts = action_dispatch::accounts::AccountState::default();
        accounts.staking.native_token_exists = true;
        let early = JailingTime::new(719_163, 0, 0);
        accounts.staking.user_delegations.insert(
            USER,
            BTreeMap::from([(
                OTHER,
                UserDelegation {
                    amount: row.stake,
                    locked_until: early,
                },
            )]),
        );
        let held = |proposer| Proposal {
            proposer,
            title: "x".into(),
            description: "y".into(),
            end_time: early,
            votes: BTreeMap::new(),
            threshold: 0,
            kind: ProposalKind::Kind0,
        };
        if row.exists {
            accounts.proposals.insert([0; 32], held(OTHER));
        }
        for i in 0..row.count {
            accounts.proposals.insert([i as u8 + 1; 32], held(USER));
        }
        let context = HandlerContext {
            now: Moment::new(row.now.major, row.now.seconds, row.now.nanos),
            mode_b9a: row.mode,
            proposal_supply: Some(ProposalSupply {
                issued: row.base,
                ..Default::default()
            }),
            ..Default::default()
        };
        let (title, desc) = ("t".repeat(row.title), "d".repeat(row.desc));
        let got = propose(&mut accounts, &context, &title, &desc, row.category);
        if row.reply == "0x1a2" {
            assert_eq!(got, Ok(HandlerResult::ProposalCreated([0; 32])), "{}", row.name);
            expect_record(&row, &accounts.proposals[&[0; 32]]);
        } else {
            assert_eq!(got, Err(Rejected(code(row.reply))), "{}", row.name);
        }
        checked += 1;
    }
    assert_eq!(checked, 47);
}
