//! `validatorL1Vote` (action arm 21, `0x2bef7b0`): validators decide together
//! on a market, a DEX, a user or a token name.
//!
//! The tracker is that at exchange `+0x4058` (`0x3691520`), and a vote counts
//! for the validator with the key that signed. The vote that decides changes
//! the state (`0x2913750`), and its refusal is then the reply to that one
//! action: the vote stays decided. The evidence is in
//! `research/work-items/RE-010-node115-l1-vote-block`,
//! `RE-010-node115-l1-vote-apply` and `RE-010-node115-l1-vote-outcome`.
//!
//! A decided `XX` for the tracker `v` also decides votes: `RE-009-i3923-l1-vote-recheck-115`
//! and `RE-009-i3923-hard-policy-recheck-apply-115`.

use std::collections::{BTreeMap, BTreeSet};

use action_dispatch::l1_vote::{TrackedVote, TrackerTime, VoteKey, VoteRound, VoteStaking, VoteTracker};
use action_dispatch::l1_vote_recheck::set_signer_fraction_and_decide;
use action_dispatch::selection::DispatchError;
use action_wire::Address;
use action_wire::user::nested::NestedAction;
use action_wire::user::nested::outcome::ValidatorL1Vote;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;
use exchange::clock::ExchangeTime;
use global_constants::ChainName;
use l1_shared::chain_ext::{ChainKind, chain_wrapper_addresses};
use node115_base::bucket_guard::BucketGuard;
use node115_orderbook::Books;
use node115_staking::StakingChain;
use node115_staking::delegation::DelegationState;
use node115_staking::jailing::JailingTime;
use node115_staking::validator_lifecycle::ValidatorLifecycleState;

use crate::ledgers::{put, take};
use crate::l1_validators::L1Validators;
use crate::perp_deploy::{Deployment, network};
use crate::perp_ledger::PerpLedger;
use crate::quote_tokens::QuoteTokenState;
use crate::spot_send::TokenIds;
use crate::trades::Venue;
use crate::user_vaults::Vaults;

mod outcomes;
mod registration;
pub use outcomes::Outcomes;
pub use registration::Counters;
pub(crate) use registration::Spot;

/// `E` for a token that does not exist, and for one other than the first.
const TAG_UNKNOWN_TOKEN: u16 = 0xfa;
const TAG_OTHER_TOKEN: u16 = 0x101;
/// `E` with one user for both stakers.
const TAG_STAKER: u16 = 0x166;

/// `validator_l1_vote_tracker`.
#[derive(Clone, Debug, PartialEq)]
pub struct L1Votes {
    tracker: VoteTracker<VoteKey>,
    /// `prune_bucket_guard`, tracker `+0x20`.
    prune: BucketGuard,
}

/// A vote that blocks take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Request(VoteKey);

impl Request {
    pub fn decode(action: &[u8]) -> Option<Self> {
        let NestedAction::ValidatorL1Vote(vote) = NestedAction::decode(action)? else { return None };
        let text = |text: &str| text.as_bytes().to_vec();
        Some(Self(match vote {
            ValidatorL1Vote::D(coin) => VoteKey::D(text(coin)),
            ValidatorL1Vote::Q(user, on) => VoteKey::Q(user, on),
            ValidatorL1Vote::C(name, user) => VoteKey::C(text(name), user),
            ValidatorL1Vote::P(dex, on) => VoteKey::P(text(dex), on),
            ValidatorL1Vote::G(coin, on) => VoteKey::G(text(coin), on),
            ValidatorL1Vote::E(e) => VoteKey::E {
                token: e.token,
                technical_staker: e.technical_staker,
                treasury_staker: e.treasury_staker,
                treasury_evm_address: e.treasury_evm_address,
                evm_rebalance_contract: e.evm_rebalance_contract,
            },
            ValidatorL1Vote::O(operation) => VoteKey::O(outcomes::key(operation)?),
        }))
    }
}

/// What the tracker reads of `c_staking` (`+0xd88`).
pub(crate) struct Voters<'a> {
    pub validators: &'a mut ValidatorLifecycleState,
    pub delegations: &'a mut DelegationState,
    /// How many validators count, at its `+0x00`.
    pub limit: Option<usize>,
    /// Its `+0x30`.
    pub members: &'a BTreeSet<Address>,
    pub chain: StakingChain,
    pub now: JailingTime,
}

/// What a decided vote changes.
pub(crate) struct Targets<'a> {
    /// `+0xb78`
    pub restricted: &'a mut BTreeSet<Address>,
    pub deployment: Option<&'a mut Deployment>,
    pub outcomes: Option<&'a mut Outcomes>,
    pub perps: &'a PerpLedger,
    pub spot: &'a mut SpotClearinghouse,
    pub ids: &'a mut TokenIds,
    pub books: &'a mut Books<u32>,
    pub quotes: Option<&'a QuoteTokenState>,
    pub validators: &'a L1Validators,
    pub vaults: &'a Vaults,
    pub native: Option<usize>,
    pub open_pairs: &'a mut BTreeSet<u64>,
    pub chain: ChainName,
    pub venue: &'a mut Venue,
    /// Whether there are orders that do not name their market.
    pub unnamed_orders: bool,
    pub now: ExchangeTime,
}

fn tracker_time(now: JailingTime) -> TrackerTime {
    TrackerTime { days: now.major.into(), secs: now.seconds, nanos: now.nanos }
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("a vote has text")
}

impl L1Votes {
    /// `signer_fraction` is that of a new entry (tracker `+0x30`), and
    /// `enabled` is at `+0x40`.
    pub fn new(signer_fraction: f64, enabled: bool, prune: BucketGuard) -> Self {
        Self { tracker: VoteTracker { tracked: BTreeMap::new(), signer_fraction, enabled }, prune }
    }

    /// Votes that are kept, with whether they were decided.
    pub fn tracked(&self) -> impl Iterator<Item = (&VoteKey, bool)> {
        self.tracker.tracked.iter().map(|(key, vote)| (key, vote.finished))
    }

    /// The votes in the order of the tracker, which is that of their keys (`0x452b0a0`).
    pub(crate) fn rows(&self) -> impl Iterator<Item = (&VoteKey, &TrackedVote)> {
        self.tracker.tracked.iter()
    }

    /// `0x2be5b68`, in the begin-block work.
    pub(crate) fn begin_block(&mut self, time_ms: u64, now: JailingTime) {
        if self.prune.guard(time_ms) {
            self.tracker.prune(tracker_time(now));
        }
    }

    /// `Ok(Err(tag))` is a reply of #115, and `Err` refuses the block.
    pub(crate) fn run(
        &mut self,
        request: &Request,
        signer: Address,
        voters: Voters<'_>,
        targets: Targets<'_>,
    ) -> Result<Result<(), u16>, String> {
        let vote = match request.0.check_entry() {
            Ok(()) => self.count(&request.0, signer, voters)?,
            Err(DispatchError::Rejected(tag)) => return Ok(Err(tag)),
            Err(error) => return Err(format!("{error:?}")),
        };
        match vote {
            Ok(true) => targets.apply(&request.0),
            Ok(false) => Ok(Ok(())),
            Err(tag) => Ok(Err(tag)),
        }
    }

    /// `XX` for the tracker `v`: the share of `members` that a vote needs.
    /// `0x2beecd0` then changes the state for each open vote that has enough
    /// now, in the order of the keys. A refusal of one goes nowhere
    /// (`0x2c94f00`) and the others follow. `Err` refuses the block. #115 also
    /// stores the second number of the policy, which nothing is known to read.
    pub(crate) fn set_signer_fraction(
        &mut self,
        fraction: f64,
        members: &BTreeSet<Address>,
        now: JailingTime,
        mut targets: Targets<'_>,
    ) -> Result<(), String> {
        let VoteTracker { tracked, signer_fraction, enabled } = &mut self.tracker;
        *signer_fraction = fraction;
        for key in set_signer_fraction_and_decide(tracked, *enabled, fraction, tracker_time(now), members) {
            let _refusal = targets.reborrow().apply(&key)?;
        }
        Ok(())
    }

    /// `0x3691520`. Whether the vote decided.
    fn count(&mut self, key: &VoteKey, signer: Address, voters: Voters<'_>) -> Result<Result<bool, u16>, String> {
        let Voters { validators, delegations, limit, members, chain, now } = voters;
        let word = key.word();
        let kind = ChainKind::from_byte(chain as u8).ok_or("unknown chain")?;
        // `0x4224b30` asks `0x46f40b0` for them, as for the signers in `signers.rs`.
        validators.protected_validators = match chain_wrapper_addresses(kind) {
            Ok(own) => own.iter().copied().collect(),
            // `Local` has no list, and only a voter gets as far as that.
            Err(error) if self.tracker.enabled && (validators.permissionless || validators.allowlist.contains(&signer)) => {
                return Err(error.into());
            }
            Err(_) => BTreeSet::new(),
        };
        let staking = VoteStaking {
            skip_validator_check: validators.permissionless,
            validators: validators.allowlist.clone(),
            state: std::mem::take(validators),
            delegations: std::mem::take(delegations),
            live_limit: limit,
            signer_set: members.clone(),
        };
        let decided = self.tracker.vote(key.clone(), word, &signer, tracker_time(now), &staking);
        (*validators, *delegations) = (staking.state, staking.delegations);
        validators.protected_validators.clear();
        match decided {
            Ok(decided) => Ok(Ok(decided)),
            Err(DispatchError::Rejected(tag)) => Ok(Err(tag)),
            Err(error) => Err(format!("{error:?}")),
        }
    }

    /// One zero byte for `None`.
    pub(crate) fn encode(votes: Option<&Self>) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, votes.is_some());
        if let Some(Self { tracker, prune }) = votes {
            put(&mut out, ((tracker.signer_fraction, tracker.enabled), (prune.bucket_millis, prune.last_bucket)));
            put(&mut out, tracker.tracked.iter().map(|(key, vote)| (key_row(key), vote_row(vote))).collect::<Vec<_>>());
        }
        out
    }

    /// The caller compares the bytes with those of [`Self::encode`], which
    /// refuses rows out of order and values where a key has none.
    pub(crate) fn decode(input: &mut &[u8]) -> Result<Option<Self>, String> {
        if !take::<bool>(input)? {
            return Ok(None);
        }
        let ((signer_fraction, enabled), (bucket_millis, last_bucket)) = take(input)?;
        let mut votes = Self::new(signer_fraction, enabled, BucketGuard { bucket_millis, last_bucket });
        for (row, vote) in take::<Vec<(KeyRow, VoteRow)>>(input)? {
            votes.tracker.tracked.insert(key(row)?, tracked(vote));
        }
        Ok(Some(votes))
    }

    #[cfg(test)]
    pub(crate) fn tracker_mut(&mut self) -> &mut VoteTracker<VoteKey> {
        &mut self.tracker
    }

    #[cfg(test)]
    pub fn sample() -> Self {
        let mut votes = Self::new(0.25, true, BucketGuard { bucket_millis: 98, last_bucket: 99 });
        let round = |pending| VoteRound { pending, validators: [[101; 20]].into(), signers: [[102; 20], [103; 20]].into() };
        let vote = |finished, round| TrackedVote {
            weights: [([101; 20], 104), ([105; 20], 106)].into(),
            fraction: 2.0 / 3.0,
            expires: TrackerTime { days: 739_252, secs: 107, nanos: 108 },
            finished,
            signer_fraction: 0.25,
            round,
        };
        let e = VoteKey::E {
            token: 109,
            technical_staker: [110; 20],
            treasury_staker: [111; 20],
            treasury_evm_address: [112; 20],
            evm_rebalance_contract: [113; 20],
        };
        let template = outcomes::Outcomes::sample().templates().next().unwrap().clone();
        let template = action_dispatch::l1_vote::OutcomeKey::RegisterTemplate(template);
        votes.tracker.tracked = [
            (VoteKey::D(b"BTC".into()), vote(false, None)),
            (VoteKey::Q([114; 20], true), vote(true, Some(round(false)))),
            (VoteKey::C(b"ABC".into(), [115; 20]), vote(false, Some(round(true)))),
            (VoteKey::P(b"xyz".into(), true), vote(false, None)),
            (VoteKey::G(b"xyz:A".into(), false), vote(true, None)),
            (VoteKey::O(template), vote(false, None)),
            (e, vote(false, None)),
        ]
        .into();
        votes
    }
}

/// Variant, text (that of `O` in JSON), token, addresses and flag.
type KeyRow = (u8, (Vec<u8>, (u64, (Vec<Address>, bool))));
type RoundRow = (bool, (Vec<Address>, Vec<Address>));
type VoteRow = ((Vec<(Address, u64)>, (f64, f64)), ((i64, (u32, u32)), (bool, Option<RoundRow>)));

fn key_row(key: &VoteKey) -> KeyRow {
    let row = |variant, text: &[u8], token, users: &[Address], on| (variant, (text.to_vec(), (token, (users.to_vec(), on))));
    match key {
        VoteKey::D(coin) => row(0, coin, 0, &[], false),
        VoteKey::Q(user, on) => row(1, &[], 0, &[*user], *on),
        VoteKey::C(name, user) => row(2, name, 0, &[*user], false),
        VoteKey::P(dex, on) => row(3, dex, 0, &[], *on),
        VoteKey::G(coin, on) => row(4, coin, 0, &[], *on),
        VoteKey::E { token, technical_staker, treasury_staker, treasury_evm_address, evm_rebalance_contract } => {
            let users = [*technical_staker, *treasury_staker, *treasury_evm_address, *evm_rebalance_contract];
            row(6, &[], *token, &users, false)
        }
        VoteKey::O(vote) => row(5, &serde_json::to_vec(vote).expect("a vote encodes to memory"), 0, &[], false),
    }
}

fn key((variant, (bytes, (token, (users, on)))): KeyRow) -> Result<VoteKey, String> {
    if std::str::from_utf8(&bytes).is_err() {
        return Err("a vote without text".into());
    }
    Ok(match (variant, &users[..]) {
        (0, []) => VoteKey::D(bytes),
        (1, &[user]) => VoteKey::Q(user, on),
        (2, &[user]) => VoteKey::C(bytes, user),
        (3, []) => VoteKey::P(bytes, on),
        (4, []) => VoteKey::G(bytes, on),
        (5, []) => VoteKey::O(serde_json::from_slice(&bytes).map_err(|error| error.to_string())?),
        (6, &[technical_staker, treasury_staker, treasury_evm_address, evm_rebalance_contract]) => {
            VoteKey::E { token, technical_staker, treasury_staker, treasury_evm_address, evm_rebalance_contract }
        }
        _ => return Err(format!("invalid vote variant {variant}")),
    })
}

fn vote_row(vote: &TrackedVote) -> VoteRow {
    let TrackerTime { days, secs, nanos } = vote.expires;
    let list = |set: &BTreeSet<Address>| set.iter().copied().collect::<Vec<_>>();
    let round = vote.round.as_ref().map(|round| (round.pending, (list(&round.validators), list(&round.signers))));
    let weights = vote.weights.iter().map(|(user, weight)| (*user, *weight)).collect();
    ((weights, (vote.fraction, vote.signer_fraction)), ((days, (secs, nanos)), (vote.finished, round)))
}

fn tracked(row: VoteRow) -> TrackedVote {
    let ((weights, (fraction, signer_fraction)), ((days, (secs, nanos)), (finished, round))) = row;
    let round = round.map(|(pending, (validators, signers))| VoteRound {
        pending,
        validators: validators.into_iter().collect(),
        signers: signers.into_iter().collect(),
    });
    let expires = TrackerTime { days, secs, nanos };
    TrackedVote { weights: weights.into_iter().collect(), fraction, expires, finished, signer_fraction, round }
}

impl Targets<'_> {
    fn reborrow(&mut self) -> Targets<'_> {
        Targets {
            restricted: self.restricted,
            deployment: self.deployment.as_deref_mut(),
            outcomes: self.outcomes.as_deref_mut(),
            spot: self.spot,
            ids: self.ids,
            books: self.books,
            venue: self.venue,
            open_pairs: self.open_pairs,
            ..*self
        }
    }

    /// `0x2913750`. `Err` is where hl-node lacks the state that the vote changes.
    fn apply(self, key: &VoteKey) -> Result<Result<(), u16>, String> {
        let deployment = self.deployment.ok_or("a decided vote needs the deployment state");
        match key {
            &VoteKey::Q(user, on) => {
                if on {
                    self.restricted.insert(user);
                } else {
                    self.restricted.remove(&user);
                }
                Ok(Ok(()))
            }
            VoteKey::D(coin) => match deployment?.halt_by_vote(text(coin), self.perps, self.now)? {
                Err(tag) => Ok(Err(tag)),
                Ok(None) => Ok(Ok(())),
                // #115 also cancels the TWAP and trigger orders of the market, but
                // only on a fresh insertion into the halted set (`0x2bee760`): a
                // market that is already halted has nothing left to cancel.
                Ok(Some(asset)) if self.unnamed_orders && !self.perps.halted.contains(&u64::from(asset)) => {
                    Err("a halt with TWAP or trigger orders, whose market is not stored, is not implemented".into())
                }
                Ok(Some(asset)) => self.venue.halt_market(asset, self.now).map(Ok),
            },
            VoteKey::P(dex, on) => deployment?.disable_by_vote(text(dex), *on, self.now),
            VoteKey::G(coin, lift) => deployment?.fee_mode_by_vote(text(coin), *lift, self.perps),
            // `+0x338`, the names that the registration at `0x3c48b40` keeps for a deployer.
            VoteKey::C(name, user) => {
                let tokens = deployment?.spot_tokens.as_mut().ok_or("the reserved token names are not known")?;
                tokens.reservations.insert(text(name).to_owned(), *user);
                Ok(Ok(()))
            }
            VoteKey::E { token, technical_staker, treasury_staker, .. } => match *token {
                token if token >= self.spot.tokens.len() as u64 => Ok(Err(TAG_UNKNOWN_TOKEN)),
                1.. => Ok(Err(TAG_OTHER_TOKEN)),
                0 if technical_staker == treasury_staker => Ok(Err(TAG_STAKER)),
                0 => Err("a decided vote on the EVM rebalance is not implemented".into()),
            },
            VoteKey::O(vote) => {
                let Targets { perps, spot, ids, books, quotes, validators, vaults, native, open_pairs, chain, now, .. } = self;
                let parts = deployment.map_err(String::from).and_then(|deployment| {
                    Ok(Spot {
                        spot,
                        market: deployment.spot_market.as_mut().ok_or("the spot market is not known")?,
                        tokens: deployment.spot_tokens.as_mut().ok_or("the registered tokens are not known")?,
                        ids,
                        books,
                        quotes: quotes.ok_or("quote_token_to_status is not known")?,
                        validators,
                        perps,
                        vaults,
                        native,
                        open_pairs,
                        chain: network(chain) as u8,
                        now,
                    })
                });
                self.outcomes.ok_or("the outcome markets are not known")?.apply(vote, parts)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use action_wire::user::ContainerMode;
    use action_wire::user::nested::outcome::{KeywordHint, OutcomeOperation, OutcomeTemplate, TemplateRole};

    /// `RE-010-node115-l1-vote-block`: the three copies of the guard.
    #[test]
    fn the_prune_guard_matches_the_interpreted_begin_block() {
        let table = include_str!("../../../research/work-items/RE-010-node115-l1-vote-block/guard.tsv");
        for line in table.lines().skip(1) {
            let [_, period, last, time, run, after]: [&str; 6] =
                line.split('\t').collect::<Vec<_>>().try_into().unwrap();
            let (days, rest) = time.split_once('+').unwrap();
            let (secs, nanos) = rest.split_once('.').unwrap();
            let [days, secs, nanos] = [days, secs, nanos].map(|s| s.parse::<i64>().unwrap());
            // #115 takes the time of the state, and zero before 1970.
            let ms = ((days - 719_163) * 86_400 + secs) * 1_000 + nanos / 1_000_000;
            let mut guard = BucketGuard { bucket_millis: period.parse().unwrap(), last_bucket: last.parse().unwrap() };
            assert_eq!(guard.guard(ms.max(0) as u64), run == "1", "{line}");
            assert_eq!(guard.last_bucket, after.parse::<u64>().unwrap(), "{line}");
        }
        assert_eq!(table.lines().count(), 61);
    }

    #[test]
    fn every_vote_decodes() {
        for key in L1Votes::sample().tracker.tracked.keys() {
            let vote = match key {
                VoteKey::D(coin) => ValidatorL1Vote::D(text(coin)),
                VoteKey::Q(user, on) => ValidatorL1Vote::Q(*user, *on),
                VoteKey::C(name, user) => ValidatorL1Vote::C(text(name), *user),
                VoteKey::P(dex, on) => ValidatorL1Vote::P(text(dex), *on),
                VoteKey::G(coin, on) => ValidatorL1Vote::G(text(coin), *on),
                &VoteKey::E { token, technical_staker, treasury_staker, treasury_evm_address, evm_rebalance_contract } => {
                    ValidatorL1Vote::E(action_wire::user::nested::outcome::EvmRebalance {
                        token,
                        technical_staker,
                        treasury_staker,
                        treasury_evm_address,
                        evm_rebalance_contract,
                    })
                }
                VoteKey::O(_) => ValidatorL1Vote::O(OutcomeOperation::RegisterTemplate(OutcomeTemplate {
                    id: "one",
                    role: TemplateRole::StandaloneOutcome { side_names: ("Yes", "No") },
                    name_and_description: ("{a}", "{b}"),
                    keyword_to_hint: vec![("b", KeywordHint::UDecimal), ("a", KeywordHint::DateTime)],
                })),
            };
            let bytes = NestedAction::ValidatorL1Vote(vote).encode(ContainerMode::Map).unwrap();
            assert_eq!(Request::decode(&bytes), Some(Request(key.clone())));
        }
        assert_eq!(Request::decode(b"\x81\xa4type\xa4noop"), None);
    }

    #[test]
    fn a_vote_key_has_one_encoding() {
        let sample = L1Votes::sample();
        let bytes = L1Votes::encode(Some(&sample));
        assert_eq!(L1Votes::decode(&mut &bytes[..]).unwrap(), Some(sample));
        assert_eq!(L1Votes::encode(None), [0]);
        for row in [(7, (vec![], (0, (vec![], false)))), (5, (b"{}".into(), (0, (vec![], false)))), (1, (vec![], (0, (vec![], true)))), (0, (vec![0xff], (0, (vec![], false))))] {
            assert!(key(row).is_err());
        }
    }
}
