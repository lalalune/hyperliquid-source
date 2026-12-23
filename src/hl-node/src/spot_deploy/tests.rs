use action_wire::user::nested::{TokenAnnotation, TokenSpec};
use clearinghouse::spot_clearinghouse::SpotTokenSpec;

use super::*;
use crate::spot_pairs::tests::{address, auction, balances, items, moment, num, sections, shown_after, shown_event};
use crate::spot_pairs::{PairBook, PairToken, SpotPair};

const CASES: &str = include_str!("../../../../research/work-items/RE-004-i3908-spot-deploy-admission/cases.tsv");
const STATES: &str = include_str!("../../../../research/work-items/RE-004-i3908-spot-deploy-admission/states.tsv");
const PAIRS: &str = include_str!("../../../../research/work-items/RE-004-i3908-spot-pair-registration/states.tsv");

fn action(name: &str, a: u64, b: u64) -> SpotDeploy<'static> {
    let spec = TokenSpec { name: "NEW", sz_decimals: 2, wei_decimals: 8 };
    let annotation = TokenAnnotation { category: "", description: "", display_name: None, keywords: vec![] };
    let token = a;
    match name {
        "registerToken" => SpotDeploy::RegisterToken(spec),
        "registerToken2" => SpotDeploy::RegisterToken2 { spec, max_gas: 0, full_name: None },
        "userGenesis" => SpotDeploy::UserGenesis {
            token,
            user_and_wei: vec![],
            existing_token_and_wei: vec![],
            blacklist_users: None,
        },
        "genesis" => SpotDeploy::Genesis { token, max_supply: "0", no_hyperliquidity: false },
        "registerSpot" => SpotDeploy::RegisterSpot { tokens: (a, b) },
        "registerHyperliquidity" => {
            SpotDeploy::RegisterHyperliquidity { spot: a, start_px: "1", order_sz: "1", n_orders: 0, n_seeded_levels: None }
        }
        "requestEvmContract" => SpotDeploy::RequestEvmContract { token, address: [0; 20], evm_extra_wei_decimals: 0 },
        "setFullName" => SpotDeploy::SetFullName { token, full_name: "" },
        "setTokenAnnotation" => SpotDeploy::SetTokenAnnotation { token, annotation },
        "setDeployerTradingFeeShare" => SpotDeploy::SetDeployerTradingFeeShare { token, share: "0" },
        "setDeployerLabel" => SpotDeploy::SetDeployerLabel { label: "" },
        "enableFreezePrivilege" => SpotDeploy::EnableFreezePrivilege { token },
        "freezeUser" => SpotDeploy::FreezeUser { token, user: [0; 20], freeze: true },
        "revokeFreezePrivilege" => SpotDeploy::RevokeFreezePrivilege { token },
        "enableQuoteToken" => SpotDeploy::EnableQuoteToken { token },
        "disableQuoteToken" => SpotDeploy::DisableQuoteToken { token },
        other => panic!("{other}"),
    }
}

fn shown_refusal(refusal: DeployRefusal) -> String {
    match refusal {
        DeployRefusal::Tag(tag) | DeployRefusal::Pair(PairRefusal::Tag(tag)) => format!("{tag:#x}"),
        DeployRefusal::Index(tag, index) => format!("{tag:#x}:{index}"),
        DeployRefusal::Text(tag, text) => format!("{tag:#x}:{text}"),
        DeployRefusal::Pair(PairRefusal::Text(text)) => format!("0xee:{text}"),
        DeployRefusal::Pair(PairRefusal::NoToken(index)) => panic!("the checks let token {index} through"),
    }
}

/// Every run of #115's handler (RE-004-i3908-spot-deploy-admission): hl-node must admit or refuse
/// each of the sixteen actions alike, and for `registerSpot` leave the same state and event.
#[test]
fn handler_checks_and_registers_as_0x2948700() {
    let (gates, st) = (sections(STATES), sections(PAIRS));
    let line = |table: &[Vec<&'static str>], key: &str| table.iter().find(|r| r[0] == key).unwrap().clone();
    let sender_of = |who: &str| address(line(&st[2], who)[1]);
    let name_of = |who: &Address| st[2].iter().find(|r| address(r[1]) == *who).unwrap()[0];
    let head: Vec<&str> = CASES.lines().next().unwrap().split('\t').collect();
    let mut counts = BTreeMap::<String, usize>::new();
    for row in CASES.lines().skip(1) {
        let cells: Vec<&str> = row.split('\t').collect();
        let f = |name: &str| cells[head.iter().position(|h| *h == name).unwrap()];
        let context = cells[..11].join(" ");
        let mut pairs = SpotPairs::default();
        let mut spot = SpotClearinghouse::default();
        for t in &st[0] {
            spot.tokens.push(SpotTokenSpec { name: t[1].into(), sz_decimals: num(t[2]), wei_decimals: num(t[3]) });
            pairs.tokens.push(PairToken {
                listed: items(t[4], ',').map(num).collect(),
                deployer: (t[5] != "-").then(|| sender_of(t[5])),
                deployer_trading_fee_share: 0,
            });
        }
        let old = |base, quote| SpotPair { base, quote, registered: moment(0) };
        pairs.books = (0..st[1].len()).map(|spot| PairBook { spot, px: 1 }).collect();
        pairs.pairs = st[1].iter().map(|p| old(num(p[1]), num(p[2]))).collect();
        if f("universe") == "wild" {
            pairs.pairs.push(old(999, 0));
        } else if f("universe") == "long" {
            pairs.pairs.resize(10_001, old(0, 0));
            pairs.pairs[9_999] = old(2, 0);
        }
        let slot = line(&st[3], f("auction"));
        pairs.deploy_auction = auction(&slot);
        spot.user_states = balances(line(&st[5], "rich")[1], sender_of);
        let mut quote_tokens = QuoteTokenState::default();
        let status = line(&st[7], "some")[1];
        quote_tokens.status =
            items(status, ',').map(|e| e.split_once('=').unwrap()).map(|(t, v)| (num(t), num(v))).collect();
        let now = moment(num(line(&st[4], "third")[1]));
        let sender = line(&st[2], f("sender"));
        let by = Registrant { sender: address(sender[1]), validator: sender[2] == "1" };
        let outcomes = line(&gates[1], f("outcomes"));
        let classes = items(line(&gates[0], f("class"))[1], ',').map(|e| e.split_once('=').unwrap());
        let gate = DeployGate {
            switched_off: f("switch") == "1",
            class_4_open: f("flags").starts_with('1'),
            other_classes_open: f("flags").ends_with('1'),
            classes: classes.map(|(w, c)| (if w == "sender" { by.sender } else { sender_of(w) }, num(c))).collect(),
            outcome_fixed: items(outcomes[1], ',').map(num).collect(),
            outcome_links: items(outcomes[2], ',')
                .map(|e| e.split_once('=').unwrap())
                .map(|(t, o)| (num(t), num(o)))
                .collect(),
        };
        let before = pairs.clone();
        let (a, b) = (num(f("a")), num(f("b")));
        let mut fee = None;
        let outcome = if f("action") == "registerSpot" {
            match gate.register_spot(&mut pairs, &mut spot, &quote_tokens, by, (a, b), now) {
                Err(_) => "panic".to_string(),
                Ok(Err(refusal)) => shown_refusal(refusal),
                Ok(Ok(done)) => {
                    fee = done.fee;
                    format!("pair:{}", done.spot)
                }
            }
        } else {
            match gate.admit(&pairs, by, &action(f("action"), a, b)) {
                Err(_) => "panic".to_string(),
                Ok(Err(refusal)) => shown_refusal(refusal),
                Ok(Ok(())) => "admitted".to_string(),
            }
        };
        *counts.entry(outcome.split(':').next().unwrap().to_string()).or_default() += 1;
        if f("outcome").starts_with("panic:") {
            assert_eq!(outcome, "panic", "{context}");
            continue;
        }
        assert_eq!(outcome, f("outcome"), "{context}");
        let after = shown_after(&before, &pairs, &spot, now, slot[2], name_of);
        let columns = ["new_pairs", "listed", "new_books", "auction_after", "wallets_after", "fees_after"];
        assert_eq!(after, columns.map(f), "{context}");
        assert_eq!(shown_event(fee.as_ref(), name_of), f("event"), "{context}");
    }
    assert_eq!(counts.values().sum::<usize>(), CASES.lines().count() - 1, "{counts:?}");
    assert!(counts["admitted"] > 300 && counts["pair"] > 100 && counts["panic"] > 10, "{counts:?}");
}
