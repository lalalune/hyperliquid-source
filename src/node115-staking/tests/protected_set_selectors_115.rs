//! Replays RE-008-i3928-protected-set-selectors-emulation/vectors.tsv: the node #115 chain-set
//! selectors A 0x46f3fc0 and B 0x46f40b0 run with their lazy initialisers, and the jailing body
//! 0x3c3c260 arms 0 (manual unjail) and 2 (vote to jail) run with the real selector A and the real
//! owner-to-signer collector 0x451d7f0. The model takes selector A as `private_ip_exempt` and
//! selector B as `protected_validators`.

use std::collections::{BTreeMap, BTreeSet};

use node115_staking::{
    Address, JailingAction, JailingTime, RegisteredValidator, ValidatorLifecycleState,
    ValidatorProfileInput,
};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-008-i3928-protected-set-selectors-emulation/vectors.tsv"
);
const HEADER: &str = "part\tcase\tinputs\tresult\tdetail";
const NOW: JailingTime = JailingTime::new(738_000, 50_000, 0);

fn hex(s: &str) -> Address {
    assert_eq!(s.len(), 40, "{s}");
    let mut out = [0; 20];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn byte(s: &str) -> Address {
    [u8::from_str_radix(s, 16).unwrap(); 20]
}

fn fields(s: &str) -> BTreeMap<&str, &str> {
    s.split(';').filter_map(|kv| kv.split_once('=')).collect()
}

fn keys(detail: &str) -> BTreeSet<Address> {
    let f = fields(detail);
    f["keys"]
        .split('+')
        .filter(|k| !k.is_empty())
        .map(hex)
        .collect()
}

struct Rows<'a>(Vec<[&'a str; 5]>);

impl<'a> Rows<'a> {
    fn load() -> Self {
        let mut lines = VECTORS.lines();
        assert_eq!(lines.next(), Some(HEADER));
        Rows(
            lines
                .map(|l| {
                    let v: Vec<&str> = l.split('\t').collect();
                    v.try_into().unwrap()
                })
                .collect(),
        )
    }

    fn part(&self, part: &'a str) -> impl Iterator<Item = &[&'a str; 5]> + '_ {
        self.0.iter().filter(move |r| r[0] == part)
    }

    /// Chain byte -> set returned by one selector, from the executed selector rows.
    fn selector(&self, name: &str) -> BTreeMap<u8, BTreeSet<Address>> {
        let mut out = BTreeMap::new();
        for r in self.part("selector") {
            let Some(chain) = r[1].strip_prefix(&format!("{name}_chain")) else {
                continue;
            };
            if r[3].starts_with("panic:") {
                assert_eq!(r[3], "panic:invalid chain");
                continue;
            }
            out.insert(chain.parse().unwrap(), keys(r[4]));
        }
        out
    }
}

fn validator(signer: Address) -> RegisteredValidator {
    RegisteredValidator {
        profile: ValidatorProfileInput {
            node_ip: [8, 8, 8, 8],
            name: "v".into(),
            description: "d".into(),
            commission_bps: 0,
            disable_delegations: false,
            signer,
        },
        registered_at: NOW,
        last_signer_or_ip_change: NOW,
        total_delegated: 0,
    }
}

fn state(
    a: &BTreeSet<Address>,
    b: &BTreeSet<Address>,
    records: &[(Address, Address)],
) -> ValidatorLifecycleState {
    let mut s = ValidatorLifecycleState {
        private_ip_exempt: a.clone(),
        protected_validators: b.clone(),
        ..Default::default()
    };
    for &(owner, signer) in records {
        s.validators.insert(owner, validator(signer));
    }
    s
}

/// Replays the unjail and vote rows with the given (A, B) per chain; returns the mismatching cases.
fn replay(
    rows: &Rows,
    a: &BTreeMap<u8, BTreeSet<Address>>,
    b: &BTreeMap<u8, BTreeSet<Address>>,
) -> Vec<String> {
    let mut bad = Vec::new();
    let (s55, s77) = (byte("55"), byte("77"));
    for r in rows.part("unjail") {
        let f = fields(r[2]);
        let chain: u8 = f["chain"].parse().unwrap();
        assert_eq!(
            (f["signer"], f["other"], f["jailed"], f["last"]),
            ("55", "10:11", "55", "now-10s")
        );
        let mut s = state(
            &a[&chain],
            &b[&chain],
            &[(hex(f["owner"]), s55), (byte("10"), byte("11"))],
        );
        s.jailed_signers.insert(s55);
        s.last_manual_unjail
            .insert(s55, JailingTime::new(NOW.major, NOW.seconds - 10, 0));
        let got = match s.apply_jailing_action(s55, NOW, JailingAction::ManualUnjail, None) {
            Ok(()) => 0x1a2,
            Err(e) => e.status_code(),
        };
        let jailed = if s.jailed_signers.contains(&s55) {
            "jailed=55"
        } else {
            "jailed=-"
        };
        if format!("{got:#x}") != r[3] || jailed != r[4] {
            bad.push(r[1].to_string());
        }
    }
    for r in rows.part("vote") {
        let f = fields(r[2]);
        let chain: u8 = f["chain"].parse().unwrap();
        assert_eq!((f["target"], f["voter"], f["other"]), ("77", "55", "10:55"));
        let mut s = state(
            &a[&chain],
            &b[&chain],
            &[(hex(f["target_owner"]), s77), (byte("10"), s55)],
        );
        // Weights far from quorum so a counted vote stays pending (the stubbed tracker never jails).
        let weights = BTreeMap::from([(s55, 1), (byte("99"), 1_000)]);
        let until = JailingTime::new(738_000, 0, 0);
        s.apply_jailing_action(
            s55,
            NOW,
            JailingAction::VoteToJail {
                target: s77,
                jail_until: until,
            },
            Some(&weights),
        )
        .unwrap();
        let got = if s.jail_votes.get(&s77).is_some_and(|v| v.contains_key(&s55)) {
            "vote"
        } else {
            "no_vote"
        };
        if r[3] != "0x1a2" || got != r[4] {
            bad.push(r[1].to_string());
        }
    }
    bad
}

#[test]
fn selectors_jail_validator_and_site_census_agree() {
    let rows = Rows::load();
    let (a, b) = (rows.selector("A"), rows.selector("B"));
    assert_eq!(a.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);
    assert_eq!(b.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);
    for chain in [1, 2] {
        assert_eq!(a[&chain], b[&chain], "chain {chain}");
        assert_eq!(a[&chain].len(), 4);
    }
    let extra: Vec<_> = b[&3].difference(&a[&3]).copied().collect();
    assert_eq!(extra, [hex("66be52ec79f829cc88e5778a255e2cb9492798fd")]);
    assert!(a[&3].is_subset(&b[&3]));
    // 0x3c35a10 reads selector B: its stack descriptor holds the B set for every chain.
    for r in rows.part("jail_validator") {
        let chain: u8 = fields(r[2])["chain"].parse().unwrap();
        if chain == 0 {
            assert_eq!(r[3], "panic:invalid chain");
        } else {
            assert_eq!(keys(r[4]), b[&chain], "{}", r[1]);
        }
    }
    let census: BTreeMap<&str, &str> = rows.part("site").map(|r| (r[1], r[3])).collect();
    assert_eq!(census.len(), 9);
    for (site, kind) in [
        ("0x3c3c5ab", "A"),
        ("0x3c3cc04", "A"),
        ("0x3c3a776", "A"),
        ("0x3c35a2e", "B"),
        ("0x3c377c7", "B"),
        ("0x4224b4e", "B"),
        ("0x2c68da5", "B"),
    ] {
        assert_eq!(census[site], kind, "{site}");
    }
}

#[test]
fn manual_unjail_and_vote_targets_use_selector_a() {
    let rows = Rows::load();
    let (a, b) = (rows.selector("A"), rows.selector("B"));
    assert_eq!(rows.part("unjail").count(), 15);
    assert_eq!(rows.part("vote").count(), 15);
    let bad = replay(&rows, &a, &b);
    assert!(bad.is_empty(), "model differs from #115 rows: {bad:?}");
}

#[test]
fn selector_b_in_both_exemptions_is_rejected() {
    // Negative control: a model that consults selector B at 0x3c3cc04/0x3c3c5ab (the pre-fix
    // single-set reading) disagrees with exactly the two Mainnet rows for the extra B key.
    let rows = Rows::load();
    let b = rows.selector("B");
    let bad = replay(&rows, &b, &b);
    assert_eq!(bad, ["chain3_wrapper", "chain3_wrapper"]);
}

#[test]
fn peer_quorum_drains_before_selector_b_can_veto_the_jail() {
    let rows = Rows::load();
    let a = &rows.selector("A")[&3];
    let b = &rows.selector("B")[&3];
    let wrapper = *b.difference(a).next().unwrap();
    let peer = *a.intersection(b).next().unwrap();
    let target = byte("91");
    let other = byte("a1");
    let previous = JailingTime::new(738_000, 100, 0);
    let until = JailingTime::new(739_000, 43_200, 500);
    let weights = BTreeMap::from([(byte("55"), 2), (byte("56"), 1)]);
    for (case, owner, expected) in [
        ("clear", wrapper, true),
        ("peer", wrapper, false),
        ("retired", wrapper, false),
        ("self", wrapper, true),
        ("ordinary", byte("31"), true),
    ] {
        let mut s = state(a, b, &[(owner, target), (peer, other)]);
        s.jailed_until.insert(target, previous);
        match case {
            "peer" | "ordinary" => {
                s.jailed_signers.insert(other);
            }
            "retired" | "self" => {
                let retired_owner = if case == "self" { owner } else { peer };
                s.retired_signer_owners.insert(byte("97"), retired_owner);
            }
            _ => {}
        }
        let action = JailingAction::VoteToJail {
            target,
            jail_until: until,
        };
        s.apply_jailing_action(byte("55"), NOW, action, Some(&weights))
            .unwrap();
        assert_eq!(s.jail_votes[&target].len(), 1, "{case}");
        s.apply_jailing_action(byte("56"), NOW, action, Some(&weights))
            .unwrap();
        assert!(s.jail_votes.is_empty(), "{case}");
        assert_eq!(s.jailed_signers.contains(&target), expected, "{case}");
        assert_eq!(
            s.jailed_until[&target],
            if expected { until } else { previous },
            "{case}"
        );
    }
}

/// RE-008 #3928 snapshot-vote-chain observes the builder result at 0x3c3c58b
/// and the pending, jailed and deadline maps after each return from 0x3c3c260.
#[test]
fn snapshot_votes_keep_jailed_peer_weight_until_the_dated_guard() {
    use node115_staking::{ActiveValidatorStake, DelegationState};

    let target = byte("91");
    let peer = byte("a1");
    let old = JailingTime::new(738_000, 100, 0);
    let records = [
        (byte("31"), target),
        (byte("41"), peer),
        (byte("51"), byte("b1")),
        (byte("61"), byte("c1")),
    ];
    let active = records[1..]
        .iter()
        .map(|&(owner, signer)| {
            (
                owner,
                ActiveValidatorStake {
                    epoch_min_stake: 1,
                    current_stake: if signer == peer { 100 } else { 1 },
                },
            )
        })
        .collect();
    let voters = [peer, byte("b1"), byte("c1")];
    let expected = BTreeMap::from(voters.map(|v| (v, 333)));
    for (jail_peer, protected) in [(false, true), (true, true), (true, false)] {
        let keys = BTreeSet::from([byte("41"), if protected { byte("31") } else { byte("51") }]);
        let mut s = state(&BTreeSet::new(), &keys, &records);
        s.jailed_until.insert(target, old);
        let mut jailed = BTreeSet::new();
        let mut pending = BTreeMap::new();
        let mut deadline = old;
        for (i, voter) in voters.into_iter().enumerate() {
            if jail_peer && i == 1 {
                s.jailed_signers.insert(peer);
                jailed.insert(peer);
            }
            let selected = s.select_epoch_owners(&active, None, &DelegationState::default());
            assert_eq!(s.signer_weights(&selected), expected);
            let until = JailingTime::new(739_000, 100 + i as u32, 0);
            s.vote_to_jail_from_snapshot(voter, target, until, Some(&selected));
            if i < 2 {
                pending
                    .entry(target)
                    .or_insert_with(BTreeMap::new)
                    .insert(voter, until);
            } else {
                pending.clear();
                if !(jail_peer && protected) {
                    jailed.insert(target);
                    deadline = JailingTime::new(739_000, 101, 0);
                }
            }
            assert_eq!(s.jail_votes, pending);
            assert_eq!(s.jailed_signers, jailed);
            assert_eq!(s.jailed_until, BTreeMap::from([(target, deadline)]));
        }
    }
}
