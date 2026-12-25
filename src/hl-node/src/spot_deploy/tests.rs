use action_wire::user::nested::{TokenAnnotation, TokenSpec};
use clearinghouse::spot_clearinghouse::{SpotTokenSpec, TokenGenesis};
use node115_staking::delegation::UserDelegation;
use node115_staking::jailing::JailingTime;

use global_constants::ChainName;
use node115_orderbook::Books;

use super::*;
use crate::quote_tokens::ReserveAccumulator;
use crate::spot_deployment::{SpotMarketInputs, deploy_tag, set_fee_share};
use crate::spot_pairs::tests::{address, auction, balances, items, moment, num, or_dash, sections, shown_after, shown_event};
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

const SWITCHES: &str = include_str!("../../../../research/work-items/RE-004-i3908-spot-token-switches/cases.tsv");

fn bytes(text: &str) -> Vec<u8> {
    text.as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
}

/// `user(i)` of the packet's emulate.py.
fn frozen(count: usize) -> BTreeSet<Address> {
    (0..count)
        .map(|i| std::array::from_fn(|at| if at < 2 { 0x40 + (i >> 8) as u8 } else { i as u8 }))
        .collect()
}

/// Every run of the six arms to the handler's return (RE-004-i3908-spot-token-switches): outcome,
/// the token's row, the status map, the reserve accumulators and the cancellation asked for. The fee
/// share and `disableQuoteToken` arms are `spot_deployment`'s, which gives tags without texts.
#[test]
fn token_switches_as_0x2948700() {
    let st = sections(PAIRS);
    let line = |table: &[Vec<&'static str>], key: &str| table.iter().find(|r| r[0] == key).unwrap().clone();
    let head: Vec<&str> = SWITCHES.lines().next().unwrap().split('\t').collect();
    let mut counts = BTreeMap::<String, usize>::new();
    for row in SWITCHES.lines().skip(1) {
        let cells: Vec<&str> = row.split('\t').collect();
        let f = |name: &str| cells[head.iter().position(|h| *h == name).unwrap()];
        let context = cells[..13].join(" ");
        let token: usize = num(f("token"));
        let mut pairs = SpotPairs::default();
        let sender_of = |who: &str| address(line(&st[2], who)[1]);
        for t in &st[0] {
            pairs.tokens.push(PairToken {
                listed: items(t[4], ',').map(num).collect(),
                deployer: (t[5] != "-").then(|| sender_of(t[5])),
                deployer_trading_fee_share: 0,
            });
        }
        if f("rows") == "many" {
            let filler = pairs.tokens[2].clone();
            pairs.tokens.resize(200, filler);
        }
        pairs.books = (0..st[1].len()).map(|spot| PairBook { spot, px: 1 }).collect();
        pairs.pairs =
            st[1].iter().map(|p| SpotPair { base: num(p[1]), quote: num(p[2]), registered: moment(0) }).collect();
        let mut frozen = (f("freeze") != "-").then(|| frozen(num(f("freeze"))));
        let mut full_name = match f("name") {
            "-" => None,
            "blank" => Some(String::new()),
            _ => Some("Old name".to_string()),
        };
        if let Some(row) = pairs.tokens.get_mut(token) {
            row.deployer_trading_fee_share = num(f("share"));
            match f("rows") {
                "none" => row.listed = vec![],
                "wide" => row.listed = vec![1, 0, 2],
                "past" => row.listed = vec![1, 3],
                _ => {}
            }
        }
        let max_supplies: BTreeMap<usize, u64> = match f("genesis") {
            "-" => vec![],
            "2" => vec![2],
            "other" => vec![1, 3, 9],
            "tree2" => vec![1, 2],
            "tree" => vec![1, 3],
            text => items(text, ',').map(num).collect(),
        }
        .into_iter()
        .map(|token| (token, 1_000 + token as u64))
        .collect();
        let status: &[(usize, u8)] = match f("status") {
            "-" => &[],
            "on" => &[(0, 0), (2, 0), (6, 0)],
            "off" => &[(0, 1), (2, 1), (6, 1)],
            "two" => &[(2, 2), (6, 3)],
            _ => &[(1, 0), (3, 1), (8, 0)],
        };
        let mut quote_tokens = QuoteTokenState { status: status.iter().copied().collect(), ..Default::default() };
        let keys: Vec<u64> = match f("reserves") {
            "empty" => vec![],
            "tree32" => (0..4).chain(100..128).collect(),
            _ => vec![0, 1, 2, 3],
        };
        let accumulator = ReserveAccumulator {
            word_00: 0,
            word_08: 0,
            value_10: 0.0,
            word_18: 0,
            time_20: None,
            spot_30: 0,
            quantity_38: 0,
            value_40: 0.0,
        };
        let reserves: BTreeMap<u64, ReserveAccumulator> = keys.iter().map(|&k| (k, accumulator)).collect();
        let argument = f("argument");
        let text = argument.strip_prefix('=').map(|hex| String::from_utf8(bytes(hex)).unwrap()).unwrap_or_default();
        let t = token as u64;
        let action = match f("action") {
            "setFullName" => SpotDeploy::SetFullName { token: t, full_name: &text },
            "setDeployerTradingFeeShare" => SpotDeploy::SetDeployerTradingFeeShare { token: t, share: &text },
            "freezeUser" => {
                let (user, freeze) = argument.split_once('/').unwrap();
                SpotDeploy::FreezeUser { token: t, user: address(user), freeze: freeze != "0" }
            }
            other => action(other, t, 0),
        };
        let sender = line(&st[2], f("sender"));
        let by = Registrant { sender: address(sender[1]), validator: sender[2] == "1" };
        let (before, old_frozen) = (pairs.clone(), frozen.clone().unwrap_or_default());
        let gate = DeployGate::default();
        let mut market = SpotMarketInputs { pairs, reserves, ..Default::default() };
        let mut cancelled = "-".to_string();
        let live = matches!(f("action"), "setDeployerTradingFeeShare" | "disableQuoteToken");
        let outcome = if live {
            let done = match gate.admit(&market.pairs, by, &action).unwrap() {
                Err(refusal) => Err(deploy_tag(refusal)),
                Ok(()) if f("action") == "disableQuoteToken" => {
                    market.disable(token, &mut quote_tokens, &Books::default(), false).unwrap().map(drop)
                }
                Ok(()) => {
                    let chain = if f("chain") == "3" { ChainName::Mainnet } else { ChainName::Testnet };
                    set_fee_share(chain, token, &mut market.pairs.tokens[token], &text).unwrap()
                }
            };
            done.map_or_else(|tag| format!("{tag:#x}"), |()| "done".into())
        } else {
            let state = TokenSwitches {
                full_name: &mut full_name,
                frozen: &mut frozen,
                quote_tokens: &quote_tokens,
                max_supplies: &max_supplies,
            };
            match gate.switch_token(&market.pairs, state, by, &action) {
                Err(_) => "panic".to_string(),
                Ok(Err(refusal)) => shown_refusal(refusal),
                Ok(Ok(cancels)) => {
                    let one = |user: Address, spot: &usize| {
                        let user: String = user.iter().map(|b| format!("{b:02x}")).collect();
                        format!("user:{spot}/{user};user_triggers:{spot}/{user};done")
                    };
                    let shown = cancels.map(|c| c.pairs.iter().map(|spot| one(c.user, spot)).collect());
                    cancelled = or_dash(shown.unwrap_or_default(), ";");
                    "done".to_string()
                }
            }
        };
        *counts.entry(outcome.split(':').next().unwrap().to_string()).or_default() += 1;
        if f("outcome").starts_with("panic:") {
            assert_eq!(outcome, "panic", "{context}");
            continue;
        }
        let expected = if live { f("outcome").split(':').next().unwrap() } else { f("outcome") };
        assert_eq!(outcome, expected, "{context}");
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let after = if token < before.tokens.len() {
            let set = frozen.as_ref().map_or("-".to_string(), |now| {
                let mark = |sign, set: Vec<&Address>| set.iter().map(|a| format!("{sign}{}", hex(&a[..]))).collect::<String>();
                let new: Vec<_> = now.difference(&old_frozen).collect();
                let gone: Vec<_> = old_frozen.difference(now).collect();
                if new.len() + gone.len() > 1 {
                    return format!("{}-all", now.len());
                }
                format!("{}{}{}", now.len(), mark('+', new), mark('-', gone))
            });
            let share = market.pairs.tokens[token].deployer_trading_fee_share.to_string();
            [set, full_name.as_ref().map_or("-".into(), |name| format!("={}", hex(name.as_bytes()))), share]
        } else {
            ["-"; 3].map(String::from)
        };
        assert_eq!(after, ["freeze_after", "name_after", "share_after"].map(f), "{context}");
        let status: Vec<String> = quote_tokens.status.iter().map(|(t, v)| format!("{t}={v}")).collect();
        assert_eq!(if status.is_empty() { "-".into() } else { status.join(",") }, f("status_after"), "{context}");
        let dropped: Vec<String> = keys.iter().filter(|k| !market.reserves.contains_key(k)).map(u64::to_string).collect();
        assert_eq!(if dropped.is_empty() { "-".into() } else { dropped.join(",") }, f("reserves_dropped"), "{context}");
        if !live {
            assert_eq!(cancelled, f("cancelled"), "{context}");
        }
        // nothing but the token's own share changed
        let mut now = market.pairs;
        if let (Some(row), Some(old)) = (now.tokens.get_mut(token), before.tokens.get(token)) {
            row.deployer_trading_fee_share = old.deployer_trading_fee_share;
        }
        assert_eq!(now, before, "{context}");
    }
    assert_eq!(counts.values().sum::<usize>(), SWITCHES.lines().count() - 1, "{counts:?}");
    assert!(counts["done"] > 700 && counts["0xee"] > 400 && counts["panic"] == 2, "{counts:?}");
}

const GENESES: &str = include_str!("../../../../research/work-items/RE-004-i3908-spot-genesis/cases.tsv");

/// The senders of the pair packet and the users the genesis packet adds.
fn holder(who: &str, senders: &[Vec<&str>]) -> Address {
    match who {
        "HL" => [0xff; 20],
        "A" => [0x44; 20],
        "B" => [0x55; 20],
        "C" => std::array::from_fn(|i| if i == 0 { 0x10 } else { 0xee }),
        n if n.starts_with('N') => [0x60 + num::<u8>(&n[1..]); 20],
        other => address(senders.iter().find(|r| r[0] == other).unwrap()[1]),
    }
}

/// Every run of the `genesis` arm to the handler's return (RE-004-i3908-spot-genesis): outcome,
/// balances, max supplies, book prices, credited tokens and events.
#[test]
fn genesis_runs_as_0x2948700() {
    let st = sections(PAIRS);
    let sender_of = |who: &str| holder(who, &st[2]);
    let named = |who: &Address| {
        let mut names = st[2].iter().map(|r| r[0]).chain(["HL", "A", "B", "C", "N0", "N1", "N2", "N3"]);
        names.find(|n| sender_of(n) == *who).unwrap()
    };
    let keyed = |text: &'static str| items(text, ',').map(|e| e.split_once('=').unwrap());
    let tokens_of = |text| -> BTreeMap<usize, u64> { keyed(text).map(|(t, v)| (num(t), num(v))).collect() };
    let joined = |map: &BTreeMap<usize, u64>| or_dash(map.iter().map(|(t, v)| format!("{t}={v}")).collect(), ",");
    let head: Vec<&str> = GENESES.lines().next().unwrap().split('\t').collect();
    let mut counts = BTreeMap::<String, usize>::new();
    for row in GENESES.lines().skip(1) {
        let cells: Vec<&'static str> = row.split('\t').collect();
        let f = |name: &str| cells[head.iter().position(|h| *h == name).unwrap()];
        let context = cells[..13].join(" ");
        let token: usize = num(f("token"));
        let (mut pairs, mut spot) = (SpotPairs::default(), SpotClearinghouse::default());
        for t in &st[0] {
            spot.tokens.push(SpotTokenSpec { name: t[1].into(), sz_decimals: num(t[2]), wei_decimals: num(t[3]) });
            pairs.tokens.push(PairToken {
                listed: items(t[4], ',').map(num).collect(),
                deployer: (t[5] != "-").then(|| sender_of(t[5])),
                deployer_trading_fee_share: 0,
            });
        }
        if token < pairs.tokens.len() {
            if f("name") != "-" {
                spot.tokens[token].name = f("name").into();
            }
            if f("listed") != "1" {
                pairs.tokens[token].listed = items(f("listed"), ',').map(num).collect();
            }
        }
        pairs.books = (0..st[1].len()).map(|spot| PairBook { spot, px: 0 }).collect();
        pairs.pairs =
            st[1].iter().map(|p| SpotPair { base: num(p[1]), quote: num(p[2]), registered: moment(0) }).collect();
        spot.user_states = balances(f("wallets"), sender_of);
        spot.token_to_max_supply = tokens_of(f("supplies"));
        if f("genesis") != "-" {
            let parts: Vec<&'static str> = f("genesis").split('|').collect();
            let staged = TokenGenesis {
                user_balances: keyed(parts[0]).map(|(who, wei)| (sender_of(who), num(wei))).collect(),
                existing_token_balances: tokens_of(parts[1]),
                blacklist_users: items(parts[2], ',').map(sender_of).collect(),
            };
            spot.token_to_genesis.insert(token, staged);
        }
        let mut delegations = DelegationState::default();
        for (who, stakes) in items(f("delegated"), ';').map(|e| e.split_once(':').unwrap()) {
            let stake = |v: &str| UserDelegation { amount: num(v), locked_until: JailingTime::EPOCH };
            let rows = stakes.split('+').enumerate().map(|(i, v)| ([i as u8 + 1; 20], stake(v))).collect();
            delegations.user_delegations.insert(sender_of(who), rows);
        }
        let text = String::from_utf8(bytes(&f("text")[1..])).unwrap();
        let action =
            SpotDeploy::Genesis { token: token as u64, max_supply: &text, no_hyperliquidity: f("no_hl") == "1" };
        let sender = st[2].iter().find(|r| r[0] == f("sender")).unwrap();
        let by = Registrant { sender: address(sender[1]), validator: sender[2] == "1" };
        let (before, staged) = (pairs.clone(), spot.token_to_genesis.clone());
        let mut credited = BTreeMap::new();
        let state = Genesis {
            spot: &mut spot,
            native: (f("native") != "-").then(|| num(f("native"))),
            delegations: &delegations,
            chain: num(f("chain")),
        };
        let (outcome, events) = match DeployGate::default().genesis(&mut pairs, state, &mut credited, by, &action) {
            Err(_) => ("panic".to_string(), vec![]),
            Ok(Err(refusal)) => (shown_refusal(refusal), vec![]),
            Ok(Ok(events)) => ("done".to_string(), events),
        };
        *counts.entry(outcome.split(':').next().unwrap().to_string()).or_default() += 1;
        if f("outcome").starts_with("panic:") {
            assert_eq!(outcome, "panic", "{context}");
            continue;
        }
        assert_eq!(outcome, f("outcome"), "{context}");
        let users = spot.user_states.iter().map(|(who, rows)| {
            let rows: Vec<String> =
                rows.iter().map(|(t, b)| format!("{t}/{}/{}/{}", b.total, b.hold, b.entry_ntl)).collect();
            format!("{}:{}", named(who), rows.join(","))
        });
        let mut users: Vec<String> = users.collect();
        users.sort();
        assert_eq!(or_dash(users, ";"), f("wallets_after"), "{context}");
        assert_eq!(joined(&spot.token_to_max_supply), f("supplies_after"), "{context}");
        let priced = pairs.books.iter().filter(|b| b.px != 0).map(|b| (b.spot, b.px)).collect();
        assert_eq!(joined(&priced), f("prices_after"), "{context}");
        let seen = credited.iter().map(|(who, tokens)| {
            let tokens: Vec<String> = tokens.iter().map(usize::to_string).collect();
            format!("{}:{}", named(who), tokens.join("+"))
        });
        assert_eq!(or_dash(seen.collect(), ","), f("credited"), "{context}");
        let events =
            events.iter().map(|e| format!("{}/{}/{:016x}", named(&e.user), e.token_name, e.amount.to_bits())).collect();
        assert_eq!(or_dash(events, ";"), f("events"), "{context}");
        assert_eq!(spot.token_to_genesis, staged, "{context}");
        pairs.books.clone_from(&before.books);
        assert_eq!(pairs, before, "{context}");
    }
    assert_eq!(counts.values().sum::<usize>(), GENESES.lines().count() - 1, "{counts:?}");
    assert!(counts["done"] > 200 && counts["0xf9"] > 250 && counts["panic"] == 4, "{counts:?}");
}

const USER_GENESES: &str =
    include_str!("../../../../research/work-items/RE-004-i3908-spot-user-genesis/cases.tsv");

/// A list of the packet: `key=value,..`, or one row `*count` times, or rows numbered `u0=..count`.
fn listed(text: &str) -> Vec<(String, String)> {
    let split = |e: &str| e.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).unwrap();
    if let Some((row, count)) = text.split_once('*') {
        return vec![split(row); num(count)];
    }
    if let Some((row, count)) = text.split_once("..") {
        return (0..num(count)).map(|i| (format!("u{i}"), split(row).1)).collect();
    }
    items(text, ',').map(split).collect()
}

/// Every run of the `userGenesis` arm to the handler's return (RE-004-i3908-spot-user-genesis):
/// outcome and staged genesis.
#[test]
fn user_genesis_runs_as_0x2948700() {
    let st = sections(PAIRS);
    let sender_of = |who: &str| match who.strip_prefix('u') {
        Some(i) => {
            let head = (0x7000_0000 + num::<u32>(i)).to_be_bytes();
            std::array::from_fn(|at| head.get(at).copied().unwrap_or(0x77))
        }
        None => holder(who, &st[2]),
    };
    let named = |who: &Address| {
        if who[4..] == [0x77; 16] {
            return format!("u{}", u32::from_be_bytes(who[..4].try_into().unwrap()) - 0x7000_0000);
        }
        let mut names = st[2].iter().map(|r| r[0]).chain(["HL", "A", "B", "C", "N0", "N1", "N2", "N3"]);
        names.find(|n| sender_of(n) == *who).unwrap().to_string()
    };
    let keyed = |text: &'static str| items(text, ',').map(|e| e.split_once('=').unwrap());
    let tokens_of = |text| -> BTreeMap<usize, u64> { keyed(text).map(|(t, v)| (num(t), num(v))).collect() };
    let hex = |text: &str| String::from_utf8(bytes(text)).unwrap();
    let head: Vec<&str> = USER_GENESES.lines().next().unwrap().split('\t').collect();
    let mut counts = BTreeMap::<String, usize>::new();
    for row in USER_GENESES.lines().skip(1) {
        let cells: Vec<&'static str> = row.split('\t').collect();
        let f = |name: &str| cells[head.iter().position(|h| *h == name).unwrap()];
        let context = cells[0];
        let (mut pairs, mut spot) = (SpotPairs::default(), SpotClearinghouse::default());
        for t in &st[0] {
            spot.tokens.push(SpotTokenSpec { name: t[1].into(), sz_decimals: num(t[2]), wei_decimals: num(t[3]) });
            pairs.tokens.push(PairToken {
                listed: items(t[4], ',').map(num).collect(),
                deployer: (t[5] != "-").then(|| sender_of(t[5])),
                deployer_trading_fee_share: 0,
            });
        }
        spot.user_states = balances(f("wallets"), sender_of);
        spot.token_to_max_supply = tokens_of(f("supplies"));
        if f("staged") != "-" {
            let parts: Vec<&'static str> = f("staged").split('|').collect();
            let users = match parts[0].strip_prefix("u0=1..") {
                Some(count) => (0..num(count)).map(|i: u32| (sender_of(&format!("u{i}")), 1)).collect(),
                None => keyed(parts[0]).map(|(who, wei)| (sender_of(who), num(wei))).collect(),
            };
            let staged = TokenGenesis {
                user_balances: users,
                existing_token_balances: tokens_of(parts[1]),
                blacklist_users: items(parts[2], ',').map(sender_of).collect(),
            };
            spot.token_to_genesis.insert(2, staged);
        }
        let mut delegations = DelegationState::default();
        for (who, stakes) in items(f("delegated"), ';').map(|e| e.split_once(':').unwrap()) {
            let stake = |v: &str| UserDelegation { amount: num(v), locked_until: JailingTime::EPOCH };
            let rows = stakes.split('+').enumerate().map(|(i, v)| ([i as u8 + 1; 20], stake(v))).collect();
            delegations.user_delegations.insert(sender_of(who), rows);
        }
        let users: Vec<_> = listed(f("users")).iter().map(|(who, wei)| (sender_of(who), hex(wei))).collect();
        let existing: Vec<_> = listed(f("existing")).iter().map(|(t, wei)| (num(t), hex(wei))).collect();
        let action = SpotDeploy::UserGenesis {
            token: num(f("token")),
            user_and_wei: users.iter().map(|(who, wei)| (*who, &wei[..])).collect(),
            existing_token_and_wei: existing.iter().map(|(t, wei)| (*t, &wei[..])).collect(),
            blacklist_users: f("black")
                .strip_prefix('+')
                .map(|rows| listed(rows).iter().map(|(who, on)| (sender_of(who), on == "1")).collect()),
        };
        let sender = st[2].iter().find(|r| r[0] == f("sender")).unwrap();
        let by = Registrant { sender: address(sender[1]), validator: sender[2] == "1" };
        let owned: Vec<Address> =
            [f("vault"), f("sub")].into_iter().filter(|who| *who != "-").map(sender_of).collect();
        let before = spot.clone();
        let state = Genesis {
            spot: &mut spot,
            native: (f("native") != "-").then(|| num(f("native"))),
            delegations: &delegations,
            chain: num(f("chain")),
        };
        let outcome = match DeployGate::default().user_genesis(&pairs, state, |who| owned.contains(who), by, &action) {
            Err(error) => panic!("{context}: {error}"),
            Ok(Err(refusal)) => shown_refusal(refusal),
            Ok(Ok(())) => "done".to_string(),
        };
        *counts.entry(outcome.split(':').next().unwrap().to_string()).or_default() += 1;
        assert_eq!(outcome, f("outcome"), "{context}");
        if outcome == "done" {
            let staged = spot.token_to_genesis.iter().map(|(token, g)| {
                let users = g.user_balances.iter().map(|(who, v)| format!("{}={v}", named(who))).collect();
                let tokens = g.existing_token_balances.iter().map(|(t, v)| format!("{t}={v}")).collect();
                let blocked = g.blacklist_users.iter().map(&named).collect();
                format!("{token}:{}|{}|{}", or_dash(users, ","), or_dash(tokens, ","), or_dash(blocked, ","))
            });
            assert_eq!(or_dash(staged.collect(), ";"), f("staged_after"), "{context}");
        } else {
            assert_eq!(spot.token_to_genesis, before.token_to_genesis, "{context}");
        }
        spot.token_to_genesis.clone_from(&before.token_to_genesis);
        assert_eq!(spot.user_states, before.user_states, "{context}");
        assert_eq!(spot.token_to_max_supply, before.token_to_max_supply, "{context}");
    }
    assert_eq!(counts.values().sum::<usize>(), USER_GENESES.lines().count() - 1, "{counts:?}");
    assert!(counts["done"] > 250 && counts["0xee"] > 200 && counts["0xf9"] > 200, "{counts:?}");
}

const RECORDS: &str = include_str!("../../../../research/work-items/RE-004-i3908-spot-token-records/cases.tsv");

/// Every run of the three arms that store a record (RE-004-i3908-spot-token-records): the outcome, and
/// the requests, the token's annotation or the labels afterwards.
#[test]
fn records_as_0x2948700() {
    let st = sections(PAIRS);
    let line = |table: &[Vec<&'static str>], key: &str| table.iter().find(|r| r[0] == key).unwrap().clone();
    let head: Vec<&str> = RECORDS.lines().next().unwrap().split('\t').collect();
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let text = |hex: &str| String::from_utf8(bytes(hex)).unwrap();
    let stamp = |hex: &str| {
        let raw = bytes(hex);
        let word = |i: usize| u32::from_le_bytes(raw[4 * i..4 * i + 4].try_into().unwrap());
        ExchangeTime::from_words([word(0), word(1), word(2)]).unwrap()
    };
    // category, description, name, keywords
    let texts = |cell: &str| {
        let parts: Vec<&str> = cell.split(';').collect();
        let keywords: Vec<String> = items(parts[3], ',').map(|word| text(&word[1..])).collect();
        (text(parts[0]), text(parts[1]), parts[2].strip_prefix('=').map(text), keywords)
    };
    let requests = |cell: &'static str| -> BTreeMap<usize, (Address, i8)> {
        let row = |entry: &'static str| {
            let (token, request) = entry.split_once('=').unwrap();
            let (contract, extra) = request.split_once('/').unwrap();
            (num(token), (address(contract), num(extra)))
        };
        items(cell, ',').map(row).collect()
    };
    // The order of the labels is that of registration, and of nothing here.
    let labels = |cell: &'static str| -> BTreeMap<Address, String> {
        items(cell, ',').map(|e| e.split_once('=').unwrap()).map(|(who, label)| (address(who), text(label))).collect()
    };
    let annotation = |cell: &'static str| {
        (cell != "-").then(|| {
            let (category, description, display_name, keywords) = texts(cell);
            let updated_at = stamp(cell.rsplit(';').next().unwrap());
            Annotation { category, description, display_name, keywords, updated_at }
        })
    };
    let mut pairs = SpotPairs::default();
    for t in &st[0] {
        pairs.tokens.push(PairToken {
            listed: items(t[4], ',').map(num).collect(),
            deployer: (t[5] != "-").then(|| address(line(&st[2], t[5])[1])),
            deployer_trading_fee_share: 0,
        });
    }
    let mut counts = BTreeMap::<String, usize>::new();
    for row in RECORDS.lines().skip(1) {
        let cells: Vec<&'static str> = row.split('\t').collect();
        let f = |name: &str| cells[head.iter().position(|h| *h == name).unwrap()];
        let context = [f("action"), f("token"), f("sender"), f("argument"), f("state"), f("chain")].join(" ");
        let token: u64 = num(f("token"));
        let argument = f("argument");
        let mut records = TokenRecords { evm_requests_open: !f("state").ends_with("/0"), ..Default::default() };
        let (mut names, mut given, label) = (vec![], None, argument.strip_prefix('=').map(text));
        let action = match f("action") {
            "requestEvmContract" => {
                let known = items(f("known"), ',').map(|e| e.split_once('=').unwrap());
                records.evm_contracts = known.map(|(token, contract)| (num(token), address(contract))).collect();
                records.evm_requests = requests(f("before"));
                let (contract, extra) = argument.split_once('/').unwrap();
                SpotDeploy::RequestEvmContract { token, address: address(contract), evm_extra_wei_decimals: num(extra) }
            }
            "setTokenAnnotation" => {
                records.annotations.extend(annotation(f("before")).map(|row| (token as usize, row)));
                let (category, description, display_name, keywords) = given.insert(texts(argument));
                let annotation = TokenAnnotation {
                    category,
                    description,
                    display_name: display_name.as_deref(),
                    keywords: keywords.iter().map(String::as_str).collect(),
                };
                SpotDeploy::SetTokenAnnotation { token, annotation }
            }
            _ => {
                names.extend(items(f("known"), ',').map(|name| &name[1..]));
                records.deployer_labels = labels(f("before"));
                SpotDeploy::SetDeployerLabel { label: label.as_deref().unwrap() }
            }
        };
        let sender = line(&st[2], f("sender"));
        let by = Registrant { sender: address(sender[1]), validator: sender[2] == "1" };
        let (before, at) = (records.clone(), (num(f("chain")), stamp(f("now"))));
        let used = |name: &str| names.contains(&name);
        let result = DeployGate::default().store_record(&pairs, &mut records, at, used, by, &action).unwrap();
        let outcome = result.map_or_else(shown_refusal, |()| "done".into());
        *counts.entry(outcome.split(':').next().unwrap().to_string()).or_default() += 1;
        assert_eq!(outcome, f("outcome"), "{context}");
        // Nothing else changes, and nothing at all after a refusal.
        let mut want = before;
        match f("action") {
            "requestEvmContract" => want.evm_requests = requests(f("after")),
            "setTokenAnnotation" => want.annotations = annotation(f("after")).map(|row| (token as usize, row)).into_iter().collect(),
            _ => want.deployer_labels = labels(f("after")),
        }
        assert_eq!(records, want, "{context} {}", hex(&by.sender));
    }
    assert_eq!(counts.values().sum::<usize>(), 1_859, "{counts:?}");
    assert_eq!(counts["done"], 336, "{counts:?}");
}
