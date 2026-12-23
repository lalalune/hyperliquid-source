//! RE-010 #3924. The governance-propose arm against the interpreted node #115 entry handler.
//!
//! Reads `research/work-items/RE-010-node115-gov-propose-entry/cases.tsv`. Each row was derived by
//! interpreting the three router copies 0x2484830, 0x59daa80 and 0x59daf10 of node #115
//! (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in `tools/x86_115.py`
//! with the supply snapshot (slot 0x64e5bc8) and the proposal creator (slot 0x64e5bd0) stubbed.
//! The handler's own outcomes (0x91, 0x10a, a propagated supply error, 0x158 for each string, the
//! identifier words, or reaching the creator) must be the dispatcher's. Where the node row reaches
//! the creator, the dispatcher continues with the creator's own checks (RE-010-node115-governance-
//! handlers: title 1..50 bytes 0x10f, description 1..1,000 bytes 0x110, duplicate identifier 0x112).
use action_dispatch::{
    action_wire::Address,
    aliases::{AliasTable, Overrides},
    checks::TradingState,
    governance::ProposalSupply,
    selection::{
        ActionView, Admission,
        DispatchError::{self, Rejected},
        HandlerContext, HandlerResult,
    },
    set_referrer::Moment,
};
use node115_staking::{JailingTime, UserDelegation};
use std::collections::{BTreeMap, BTreeSet};

const USER: Address = [1; 20];
const OTHER: Address = [3; 20];
const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-gov-propose-entry/cases.tsv");

fn unexpected(va: u64, _: &[u8]) -> Result<usize, DispatchError> {
    panic!("unexpected resolver {va:#x}")
}

struct Row<'a> {
    name: &'a str,
    mode: u8,
    id_word: bool,
    native: bool,
    supply_ok: bool,
    title: usize,
    desc: usize,
    create_ok: bool,
    reply: &'a str,
    error: &'a str,
    event: Option<(u8, u64, u64, u64)>,
}

fn parse(line: &str) -> Row<'_> {
    let c: Vec<&str> = line.split('\t').collect();
    assert_eq!(c.len(), 17, "{line}");
    let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
    let event = (c[12] != "-").then(|| {
        let e: Vec<&str> = c[12].split(',').collect();
        (
            e[0].parse().unwrap(),
            hex(e[1]),
            hex(e[2]),
            e[3].parse().unwrap(),
        )
    });
    Row {
        name: c[0],
        mode: c[1].parse().unwrap(),
        id_word: c[2] == "1",
        native: c[3] == "1",
        supply_ok: c[4] == "1",
        title: c[5].parse().unwrap(),
        desc: c[6].parse().unwrap(),
        create_ok: c[8] == "1",
        reply: c[9],
        error: c[10],
        event,
    }
}

fn propose(
    accounts: &mut action_dispatch::accounts::AccountState,
    context: &HandlerContext,
    title: &str,
    desc: &str,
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
    d[0x61] = 1;
    let action = ActionView {
        strings: &[(8, title.as_bytes()), (0x20, desc.as_bytes())],
        ..ActionView::inline(&d)
    };
    gate.handle(action, USER, context, unexpected, |_| ())
}

fn proposer(native: bool) -> action_dispatch::accounts::AccountState {
    let mut accounts = action_dispatch::accounts::AccountState::default();
    accounts.staking.native_token_exists = native;
    let early = JailingTime::new(719_163, 0, 0);
    accounts.staking.user_delegations.insert(
        USER,
        BTreeMap::from([(
            OTHER,
            UserDelegation {
                amount: 1_000_000_000,
                locked_until: early,
            },
        )]),
    );
    accounts
}

#[test]
fn gov_propose_arm_agrees_with_interpreted_entry_handler() {
    let mut lines = CASES.lines();
    assert!(lines.next().unwrap().starts_with("scenario\tmode\t"));
    let (words_a, words_b) = (0x1122_3344_5566_7788u64, 0x99aa_bbccu64);
    let mut rows = 0;
    for line in lines {
        let row = parse(line);
        let mut accounts = proposer(row.native);
        let supply = ProposalSupply {
            token: if row.supply_ok { 0 } else { 1 },
            issued: if row.supply_ok { 10_000 } else { u64::MAX },
            ..Default::default()
        };
        let context = HandlerContext {
            now: Moment::new(719_163, 86_399, 123),
            mode_b9a: row.mode,
            event_words: row.id_word.then_some([words_a, words_b]),
            proposal_supply: Some(supply),
            ..Default::default()
        };
        let (title, desc) = ("t".repeat(row.title), "d".repeat(row.desc));
        if !row.create_ok {
            // The node row's creator stub returned 0x112; reproduce it with an existing identifier.
            assert!(matches!(
                propose(&mut accounts, &context, "existing", "unchanged"),
                Ok(HandlerResult::ProposalCreated(_))
            ));
        }
        let before = accounts.proposals.clone();
        let got = propose(&mut accounts, &context, &title, &desc);
        // The identifier words reach 0x421dc00 as (mode, +0x28, +8, 0) only when the state word is 1.
        assert_eq!(
            row.event.is_some(),
            row.id_word && row.mode != 3,
            "{}",
            row.name
        );
        if let Some((mode, a, b, c)) = row.event {
            assert_eq!(
                (mode, a, b, c),
                (row.mode, words_a, words_b, 0),
                "{}",
                row.name
            );
        }
        let id = row.event.map_or([0; 32], |(m, a, b, c)| {
            node115_event_context_id::event_context(m, a, b, c)
        });
        match (row.reply, row.error) {
            ("error", code) => {
                let code = u16::from_str_radix(code.trim_start_matches("0x"), 16).unwrap();
                // Supply (0xc3 from the overflow input) and creator (0x112) errors are copied unchanged.
                assert_eq!(got, Err(Rejected(code)), "{}", row.name);
            }
            (reply, "-") if reply.starts_with("proposed:") => {
                assert_eq!(reply == "proposed:zero", !row.id_word, "{}", row.name);
                let expected = if !(1..=50).contains(&row.title) {
                    Err(Rejected(0x10f))
                } else if !(1..=1000).contains(&row.desc) {
                    Err(Rejected(0x110))
                } else {
                    Ok(HandlerResult::ProposalCreated(id))
                };
                assert_eq!(got, expected, "{}", row.name);
                if got.is_ok() {
                    assert_eq!(accounts.proposals.len(), before.len() + 1, "{}", row.name);
                    let p = &accounts.proposals[&id];
                    assert!(p.votes.is_empty(), "{}", row.name);
                    assert_eq!(
                        (p.title.as_str(), p.description.as_str(), p.proposer),
                        (&*title, &*desc, USER)
                    );
                }
            }
            other => panic!("{}: unexpected node reply {other:?}", row.name),
        }
        // 0x3c348b0 returns before the insert on every rejection, including
        // a duplicate ID. Check the original record as well as the map size.
        if got.is_err() {
            assert_eq!(accounts.proposals, before, "{}", row.name);
        }
        rows += 1;
    }
    assert_eq!(rows, 20);
}

// This second table follows the handler's indirect call through 0x3c47b60.
// Only the last of the three floors reports a borrow, even on a later title error.
#[test]
fn gov_propose_reports_only_a_borrow_on_the_final_deduction() {
    use std::cell::Cell;
    thread_local! { static REPORTS: Cell<u64> = const { Cell::new(0) }; }
    let cases = include_str!(
        "../../../research/work-items/RE-010-node115-proposal-supply-deduction/cases.tsv"
    );
    let mut rows = 0;
    for line in cases.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        assert_eq!(fields.len(), 11);
        let n = |i: usize| fields[i].parse::<u64>().unwrap();
        let mut state = proposer(true);
        let mut second = [0; 20];
        second[18..].copy_from_slice(&[0xde, 0xad]);
        let context = HandlerContext {
            now: Moment::new(719_163, 86_399, 123),
            mode_b9a: 2,
            proposal_supply: Some(ProposalSupply {
                token: n(0) as usize,
                issued: n(1),
                removed: n(2),
                excluded: vec![([0; 20], n(3)), (second, n(4))],
                staking_deduction: if n(5) == 1 { n(6) } else { 0 },
            }),
            report_proposal_supply_underflow: Some(|| REPORTS.set(REPORTS.get() + 1)),
            ..Default::default()
        };
        REPORTS.set(0);
        let reply = propose(&mut state, &context, &"t".repeat(n(7) as usize), "t");
        assert_eq!(REPORTS.get(), n(10), "{line}");
        if n(8) == 0 {
            assert_eq!(reply, Ok(HandlerResult::ProposalCreated([0; 32])), "{line}");
            let threshold = node115_staking::ProposalKind::Kind1.quorum(n(9));
            assert_eq!(state.proposals[&[0; 32]].threshold, threshold, "{line}");
        } else {
            assert_eq!(reply, Err(Rejected(n(8) as u16)), "{line}");
            assert!(state.proposals.is_empty());
        }
        rows += 1;
    }
    assert_eq!(rows, 219);
}
