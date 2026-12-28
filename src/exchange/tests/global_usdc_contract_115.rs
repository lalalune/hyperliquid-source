//! RE-010 #3912. Native sequence results from three #115 executors.
use action_wire::user::{
    nested::global::{BbAddress, GlobalVote, UpperBb},
    ContainerMode,
};
use exchange::{global_actions::GlobalActionError, orchestrator::Exchange, Address};
use node115_assets::{RecordingSpotCreditOverflowSink, SpotBalanceRow, SpotTokenMeta};

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-i3912-exchange-receivers-115/contract.tsv");
const ZERO: Address = [0; 20];

fn address(index: u8) -> Address {
    match index {
        0..=2 => [index * 17; 20],
        3 | 4 => std::array::from_fn(|i| i as u8 + 1 + u8::from(index == 4 && i == 19)),
        5 => std::array::from_fn(|i| if i == 19 { 255 } else { 0 }),
        _ => panic!("unknown test address"),
    }
}

fn initial(row: &[&str], system: Address) -> Exchange {
    let mut ex = Exchange::new();
    ex.end_state.special_token = row[0].parse().ok();
    ex.spot_meta.tokens = vec![
        SpotTokenMeta {
            sz_decimals: 0,
            wei_decimals: 6
        };
        2
    ];
    let state = &mut ex.global_settings.usdc;
    state.initial_usdc_evm_system_balance = row[4].parse().unwrap();
    state.contracts = [(0, (address(1), 3)), (1, (address(2), 3))].into();
    state.records.insert(system);
    for (user, total, hold) in [(system, row[1], row[2]), (ZERO, row[3], "0")] {
        state.balances.insert(
            user,
            SpotBalanceRow {
                total: total.parse().unwrap(),
                hold: hold.parse().unwrap(),
                entry_ntl: 99,
            },
        );
    }
    ex
}

#[test]
fn replay_contract_sequences_in_both_container_modes() {
    let mut count = 0;
    for mode in [ContainerMode::Array, ContainerMode::Map] {
        let mut ex = Exchange::new();
        for line in CASES.lines().skip(1) {
            let f: Vec<_> = line.split('\t').collect();
            let system = if f[0] == "0" {
                [0x22; 20]
            } else {
                let mut a = ZERO;
                a[0] = 0x20;
                a
            };
            let step: usize = f[6].parse().unwrap();
            if step == 0 {
                ex = initial(&f, system);
            }
            let a = address(f[5].as_bytes()[step] - b'0');
            let vote = GlobalVote::BB(UpperBb::LowerL(BbAddress { a }));
            let bytes = vote.encode(mode).unwrap();
            let decoded = GlobalVote::decode(&bytes).unwrap();
            let mut probe = ex.global_settings.usdc.clone();
            let mut reports = RecordingSpotCreditOverflowSink::default();
            let direct = probe.apply(a, 2, ex.end_state.special_token, &mut reports);
            let result = ex.apply_global(0, &decoded, |_| unreachable!());
            assert_eq!(result, direct, "{line}");
            let state = &ex.global_settings.usdc;
            assert_eq!(state, &probe, "{line}");
            let (status, text) = match result {
                Ok(()) => (0x1a2, "-"),
                Err(err @ GlobalActionError::Static(text)) => (err.status().unwrap(), text),
                other => panic!("{other:?} {line}"),
            };
            assert_eq!(
                (format!("{status:x}").as_str(), text),
                (f[7], f[8]),
                "{line}"
            );
            let value = |i: usize| f[i].parse::<u64>().unwrap();
            assert_eq!(state.initial_usdc_evm_system_balance, value(9), "{line}");
            assert_eq!(
                state.balances[&system],
                SpotBalanceRow {
                    total: value(10),
                    hold: value(11),
                    entry_ntl: 99
                },
                "{line}"
            );
            assert_eq!(
                state.balances[&ZERO],
                SpotBalanceRow {
                    total: value(12),
                    hold: 0,
                    entry_ntl: 99
                },
                "{line}"
            );
            assert_eq!(
                state.contracts[&0],
                (address(f[13].parse().unwrap()), f[14].parse().unwrap()),
                "{line}"
            );
            assert_eq!(state.contracts[&1], (address(2), 3));
            assert_eq!(state.holders.len() as u64, value(15), "{line}");
            if !state.holders.is_empty() {
                assert_eq!(state.holders, [system, ZERO].into());
            }
            let sites: Vec<_> = reports
                .events
                .iter()
                .map(|(site, _)| format!("{site:?}"))
                .collect();
            assert_eq!(
                if sites.is_empty() {
                    "-".to_owned()
                } else {
                    sites.join(",")
                },
                f[16],
                "{line}"
            );
            count += 1;
        }
    }
    assert_eq!(count, 228);
}

#[test]
fn reset_only_the_four_high_water_words() {
    for mode in [ContainerMode::Array, ContainerMode::Map] {
        let bytes = GlobalVote::BB(UpperBb::B).encode(mode).unwrap();
        let vote = GlobalVote::decode(&bytes).unwrap();
        for latched in [true, false] {
            for flags in [0, u64::MAX, 0x1234_5678_9abc_def0] {
                let mut ex = Exchange::new();
                ex.end_state.high_water = [flags, 1, flags, flags ^ 42];
                ex.end_state.latched = latched;
                ex.global_settings.usdc.initial_usdc_evm_system_balance = 24;
                let old = ex.global_settings.clone();
                ex.apply_global(0, &vote, |_| unreachable!()).unwrap();
                assert_eq!(ex.end_state.high_water, [0; 4]);
                assert_eq!(ex.end_state.latched, latched);
                assert_eq!(ex.global_settings, old);
            }
        }
    }
}

fn held_entries(spec: &str) -> Vec<(Address, u64)> {
    spec.split(',')
        .filter(|s| *s != "-")
        .map(|s| {
            let (key, value) = s.split_once('=').unwrap();
            ([key.parse().unwrap(); 20], value.parse().unwrap())
        })
        .collect()
}

#[test]
fn held_changes_are_checked_before_any_balance_moves() {
    use action_wire::user::SignedBody;
    let cases =
        include_str!("../../../research/work-items/RE-010-i3912-exchange-receivers-115/held.tsv");
    let mut count = 0;
    for line in cases.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let rows = held_entries(f[1]);
        let vote = GlobalVote::BB(UpperBb::I(rows.clone()));
        for mode in [ContainerMode::Array, ContainerMode::Map] {
            let mut ex = Exchange::new();
            ex.end_state.held = held_entries(f[0]).into_iter().collect();
            ex.end_state.latched = mode == ContainerMode::Map;
            let encoded = vote.encode(mode).unwrap();
            let written = SignedBody::write(&encoded).unwrap();
            let named = SignedBody::decode(&written, true).unwrap().named().unwrap();
            let decoded = GlobalVote::decode(&named).unwrap();
            let mut probe = exchange::end_block::EndBlockState::default();
            probe.held = ex.end_state.held.clone();
            let direct = probe.subtract_held(&rows);
            let result = ex.apply_global(0, &decoded, |_| unreachable!());
            assert_eq!(result, direct.map(|_| ()), "{line}");
            assert_eq!(probe.held, ex.end_state.held);
            match direct {
                Ok(n) => {
                    assert_eq!(f[2], "1a2");
                    assert_eq!(n, f[8].parse::<usize>().unwrap(), "{line}");
                }
                Err(GlobalActionError::Rejected { status, detail }) => {
                    assert_eq!(format!("{status:x}"), f[2]);
                    let stable = f[3] == f[4] && f[3] == f[5];
                    assert_eq!(detail, stable.then(|| f[3].parse().unwrap()), "{line}");
                }
                other => panic!("{other:?} {line}"),
            }
            assert_eq!(
                ex.end_state.held,
                held_entries(f[6]).into_iter().collect(),
                "{line}"
            );
            assert_eq!(ex.end_state.latched, mode == ContainerMode::Map);
            count += 1;
        }
    }
    assert_eq!(count, 48);
}

#[test]
fn release_drains_before_the_first_transfer_and_ignores_refusals() {
    use exchange::{end_block::EndBlockCheck, token_scaling::U256};
    let cases = include_str!(
        "../../../research/work-items/RE-010-i3912-exchange-receivers-115/release.tsv"
    );
    let mut count = 0;
    for mode in [ContainerMode::Map, ContainerMode::Array] {
        let bytes = GlobalVote::BB(UpperBb::D).encode(mode).unwrap();
        let vote = GlobalVote::decode(&bytes).unwrap();
        for line in cases.lines().skip(1) {
            let f: Vec<_> = line.split('\t').collect();
            let mut ex = Exchange::new();
            let old = if f[4] == "3" {
                vec![([1; 20], 10), ([3; 20], 0), ([4; 20], u64::MAX)]
            } else {
                vec![]
            };
            ex.end_state.held = old.iter().copied().collect();
            ex.end_state.latched = f[3] == "1";
            ex.end_state.high_water = [17; 4];
            ex.end_state.special_token = Some(f[2].parse().unwrap());
            let system = if f[2] == "0" {
                [0x22; 20]
            } else {
                let mut a = ZERO;
                a[0] = 0x20;
                a
            };
            if f[0] != "empty" {
                ex.spot_meta.tokens.push(SpotTokenMeta {
                    sz_decimals: 0,
                    wei_decimals: 6,
                });
                if f[0] != "none" {
                    let extra = if f[0] == "bad" { 3 } else { -2 };
                    ex.global_settings
                        .usdc
                        .contracts
                        .insert(0, ([5; 20], extra));
                }
            }
            let needs = f[3] == "0" && matches!(f[0], "0" | "1" | "2");
            let result = ex.apply_global(0, &vote, |_| unreachable!());
            assert_eq!(
                result,
                if needs {
                    Err(GlobalActionError::Unsupported)
                } else {
                    Ok(())
                }
            );
            let mut checked = false;
            let mut sends = Vec::new();
            let mut replies = f[6].split(',').filter(|s| *s != "-");
            ex.release_held_usdc(
                |state, sum| {
                    checked = true;
                    assert_eq!(sum, 0);
                    assert_eq!(state.end_state.held.len(), old.len());
                    match f[5] {
                        "1" => EndBlockCheck::Compare(U256([0; 4])),
                        "0" => EndBlockCheck::Latch,
                        "2" => EndBlockCheck::Unchanged,
                        _ => panic!("{line}"),
                    }
                },
                |state, from, to, amount| {
                    assert_eq!(from, system);
                    assert!(state.end_state.held.is_empty());
                    sends.push((to, amount));
                    u16::from_str_radix(replies.next().unwrap(), 16).unwrap()
                },
            );
            assert_eq!(checked, needs, "{line}");
            assert_eq!(sends, if f[5] == "1" { old } else { vec![] }, "{line}");
            assert_eq!(replies.next(), None);
            assert_eq!(ex.end_state.held, held_entries(f[7]).into_iter().collect());
            assert_eq!(ex.end_state.high_water, [17; 4]);
            assert_eq!(ex.end_state.latched, f[3] == "1");
            count += 1;
        }
    }
    assert_eq!(count, 112);
}
