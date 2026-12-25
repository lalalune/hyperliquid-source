//! spotDeploy's handler `0x2948700`: the checks every one of its sixteen actions passes first, and
//! its `registerSpot` arm. Evidence: `research/work-items/RE-004-i3908-spot-deploy-admission`.
//! [`DeployGate::switch_token`] has the arms that change a token's full name or frozen users:
//! `research/work-items/RE-004-i3908-spot-token-switches`. [`DeployGate::genesis`] is the `genesis`
//! arm: `research/work-items/RE-004-i3908-spot-genesis`; [`DeployGate::user_genesis`] stages it:
//! `research/work-items/RE-004-i3908-spot-user-genesis`. [`DeployGate::store_record`] has the arms that
//! store a record of a token or deployer: `research/work-items/RE-004-i3908-spot-token-records`.
//!
//! Signed actions enter via `spot_deployment`, `spot_token_deployment` and `spot_token_actions` when
//! their inputs are known.

use std::collections::{BTreeMap, BTreeSet};
use std::num::IntErrorKind;

use action_dispatch::set_referrer::Moment;
use action_dispatch::spot_classes::token_class;
use action_wire::user::nested::SpotDeploy;
use clearinghouse::spot_clearinghouse::{SpotClearinghouse, SpotClearinghouseError};
use dex_registry::registry::{DexNameStatus, check_dex_short_name};
use exchange::annotation::Annotation;
use exchange::clock::ExchangeTime;
use exchange::token_scaling::{TokenDecimals, scaled_mul_div};
use node115_staking::delegation::DelegationState;

use crate::delegation::delegated;
use crate::quote_tokens::{QuoteTokenState, TAG_NOT_ELIGIBLE, TAG_TEXT};
use crate::spot_pairs::{PairRefusal, Registered, Registrant, SpotPairs, TAG_NOT_DEPLOYER};

type Address = [u8; 20];

/// `0x2948729`: spot deploys are switched off (exchange `+0x42ac`).
pub const TAG_SWITCHED_OFF: u16 = 0x108;
/// `0x294877b` and `0x294879a`: the sender's class may not deploy.
pub const TAG_CLASS: u16 = 0x185;
/// `0x2c58a49`: the action's token is past the token rows.
pub const TAG_NO_TOKEN: u16 = 0xfa;
/// `0x2c58c06`: no such pair.
pub const TAG_NO_PAIR: u16 = 0x66;
/// `0x2c58bf8`: the pair index is past what an asset index can hold.
pub const TAG_PAIR_RANGE: u16 = 0x154;
/// `0x2c57c1b`, with [`OUTCOME_TOKEN`]
pub const TAG_OUTCOME: u16 = 0x191;
/// `0x60e6d5`
pub const OUTCOME_TOKEN: &str = "action not allowed for outcome deploy";
/// `0x60e77e`
pub const NO_DEPLOYED_TOKEN: &str = "deployer has not deployed a spot token";
/// `0x2948c37`, `0x2948a6a`: a string of the action is longer than [`MAX_TEXT`] bytes.
pub const TAG_TEXT_TOO_LONG: u16 = 0x158;
pub const MAX_TEXT: usize = 100;
/// `0x2c541c6`
pub const MAX_FULL_NAME: usize = 50;
/// `0x7bc079`
pub const FULL_NAME_SET: &str = "full name already set";
/// `0x7bc08e`
pub const FULL_NAME_LENGTH: &str = "token full name must be between 1 and 50 characters long";
/// `0x2c56b85`: "genesis already happened".
pub const TAG_AFTER_GENESIS: u16 = 0xf9;
/// `0x3c4a5b6`: a token has at most this many frozen users.
pub const MAX_FROZEN: usize = 1_000;
/// `0x7bc29c`
pub const TOO_MANY_FROZEN: &str = "exceeded user limit";
/// `0x7bc2af`
pub const NO_FREEZE_PRIVILEGE: &str = "already revoked token freeze privilege";
/// `0x7bc344`
pub const STILL_FROZEN: &str = "cannot revoke token freeze privilege when there are frozen users";
/// `0x2948df1`: on chain 3 a contract may be asked for only with the switch at exchange `+0x37d9`.
pub const TAG_NO_EVM_REQUESTS: u16 = 0x91;
/// `0x7bc2d5`
pub const EVM_CONTRACT_USED: &str = "Address is already used as EVM contract";
/// `0x7bc2fc`
pub const EVM_CONTRACT_SET: &str = "evm contract already set";
/// `0x7bc314`
pub const EVM_DECIMALS: &str = "EVM extra wei decimals must be between -2 and 18";
/// `0x7bc26f`
pub const ANNOTATION_TOO_SOON: &str = "can only change token annotation once per day";
/// `0x5ff58e`
pub const LABEL_LENGTH: &str = "deployer label must be between 2 and 4 characters long";
/// `0x5ff5c4`
pub const LABEL_CANONICAL: &str = "deployer label cannot use canonical name";
/// `0x5ff5ec`
pub const LABEL_CHARACTERS: &str = "deployer label only accepts lower case characters";
/// `0x60e67d`
pub const LABEL_USED: &str = "duplicate deployer label";
/// `0x60e663`
pub const LABEL_SET: &str = "deployer label already set";
/// `0x2c58b94`: pair indices end here, whatever the number of pairs.
const PAIR_INDICES: u64 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeployRefusal {
    Tag(u16),
    /// A tag with the index it names.
    Index(u16, u64),
    Text(u16, &'static str),
    /// The registration's own answer, for `registerSpot`.
    Pair(PairRefusal),
}

/// What the checks read besides the pairs and token rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeployGate {
    /// exchange `+0x42ac`
    pub switched_off: bool,
    /// exchange `+0x7b8`: class 4 may act
    pub class_4_open: bool,
    /// exchange `+0x7b9`: classes 3 and 5 up may act
    pub other_classes_open: bool,
    /// byte `+0x3c` of the records at exchange `+0x968`; an address without a record is class 0
    pub classes: BTreeMap<Address, u8>,
    /// exchange `+0x290`: tokens that count as outcome tokens by themselves
    pub outcome_fixed: BTreeSet<usize>,
    /// exchange `+0xd8`: token to outcome
    pub outcome_links: BTreeMap<usize, usize>,
}

/// `0x2c5256e`, with the kind of the failure: 0 empty, 1 not a digit, 2 past `u64`.
pub const TAG_NOT_INTEGER: u16 = 0xbc;
/// `0x3bf5c33`: the notional a whole supply starts with, USDC in 8 decimals.
pub const GENESIS_NOTIONAL: u64 = 1_000_000_000_000;

/// What [`DeployGate::genesis`] and [`DeployGate::user_genesis`] change and read besides the pairs and token rows.
pub struct Genesis<'a> {
    pub spot: &'a mut SpotClearinghouse,
    /// exchange `+0x80`: the staked token
    pub native: Option<usize>,
    pub delegations: &'a DelegationState,
    /// exchange `+0xb9a`
    pub chain: u8,
}

/// `0x2948df1`: no blacklist on chain 3.
pub const TAG_NO_BLACKLIST: u16 = 0x91;
/// `0x2948b4a`..: the most rows of each list of a `userGenesis`.
pub const MAX_GENESIS_ROWS: usize = 10_000;
/// `0x60e6fa`
pub const GENESIS_LIMITS: &str = "at most 10000 genesis users and 2 anchor tokens are allowed";
/// `0x60e735`
pub const OWNED_ACCOUNT: &str = "vaults and subaccounts are not allowed in genesis";
/// `0x60e766`
pub const NO_MAX_SUPPLY: &str = "missing token max_supply";

/// The ledger event of one user's genesis balance (kind `0x10`), in whole tokens.
#[derive(Clone, Debug, PartialEq)]
pub struct GenesisEvent {
    pub user: Address,
    pub token_name: String,
    pub amount: f64,
}

/// What [`DeployGate::switch_token`] changes of the token and reads besides its row.
pub struct TokenSwitches<'a> {
    /// row `+0x68`
    pub full_name: &'a mut Option<String>,
    /// row `+0x10`: the frozen users; `None` without the freeze privilege
    pub frozen: &'a mut Option<BTreeSet<Address>>,
    pub quote_tokens: &'a QuoteTokenState,
    /// exchange `+0x590`, `SpotClearinghouse::token_to_max_supply`: the tokens whose genesis has
    /// happened
    pub max_supplies: &'a BTreeMap<usize, u64>,
}

/// What [`DeployGate::store_record`] writes, and what it reads besides the names in use.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenRecords {
    /// row `+0x80`
    pub annotations: BTreeMap<usize, Annotation>,
    /// row `+0x12c`: the contract of a token that has one
    pub evm_contracts: BTreeMap<usize, Address>,
    /// exchange `+0x5f0`: the contract asked for and its extra wei decimals, by token
    pub evm_requests: BTreeMap<usize, (Address, i8)>,
    /// exchange `+0x2b0`
    pub deployer_labels: BTreeMap<Address, String>,
    /// exchange `+0x37d9`; only chain 3 looks at it
    pub evm_requests_open: bool,
}

/// The orders `freezeUser` cancels: this user's, in these pairs in this order (`0x23e3680`,
/// `0x2d34a60`). The caller has the books.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cancels {
    pub user: Address,
    pub pairs: Vec<usize>,
}

/// The token or pair an action acts on, as the jump tables `0x60aeac` and `0x60ae6c` select it.
enum Subject {
    None,
    Token(u64),
    Pair(u64),
    NewPair(u64, u64),
    AnyDeployed,
}

fn subject(action: &SpotDeploy<'_>) -> Subject {
    match action {
        SpotDeploy::RegisterToken(_) | SpotDeploy::RegisterToken2 { .. } => Subject::None,
        SpotDeploy::RegisterSpot { tokens } => Subject::NewPair(tokens.0, tokens.1),
        SpotDeploy::RegisterHyperliquidity { spot, .. } => Subject::Pair(*spot),
        SpotDeploy::SetDeployerLabel { .. } => Subject::AnyDeployed,
        SpotDeploy::UserGenesis { token, .. }
        | SpotDeploy::Genesis { token, .. }
        | SpotDeploy::RequestEvmContract { token, .. }
        | SpotDeploy::SetFullName { token, .. }
        | SpotDeploy::SetTokenAnnotation { token, .. }
        | SpotDeploy::SetDeployerTradingFeeShare { token, .. }
        | SpotDeploy::EnableFreezePrivilege { token }
        | SpotDeploy::FreezeUser { token, .. }
        | SpotDeploy::RevokeFreezePrivilege { token }
        | SpotDeploy::EnableQuoteToken { token }
        | SpotDeploy::DisableQuoteToken { token } => Subject::Token(*token),
    }
}

impl DeployGate {
    /// `0x2948700`..`0x29487c4`, in #115's order: the switch, the owner, the sender's class, the
    /// outcome tokens. `Err` is a #115 panic.
    pub fn admit(
        &self,
        pairs: &SpotPairs,
        by: Registrant,
        action: &SpotDeploy<'_>,
    ) -> Result<Result<(), DeployRefusal>, String> {
        if self.switched_off {
            return Ok(Err(DeployRefusal::Tag(TAG_SWITCHED_OFF)));
        }
        let subject = subject(action);
        if let Err(refusal) = owner(pairs, by, &subject)? {
            return Ok(Err(refusal));
        }
        let open = match self.classes.get(&by.sender).copied().unwrap_or(0) {
            0..=2 => true,
            4 => self.class_4_open,
            _ => self.other_classes_open,
        };
        if !open {
            return Ok(Err(DeployRefusal::Tag(TAG_CLASS)));
        }
        Ok(self.outcome(pairs, &subject))
    }

    /// `0x2c57b00`: an action on an outcome token is refused, a new pair for either of its tokens
    /// and a `registerHyperliquidity` for either token of its pair.
    fn outcome(&self, pairs: &SpotPairs, subject: &Subject) -> Result<(), DeployRefusal> {
        let tokens = match *subject {
            Subject::None | Subject::AnyDeployed => return Ok(()),
            Subject::Token(token) => vec![token as usize],
            Subject::Pair(spot) => {
                let pair = &pairs.pairs[spot as usize]; // the owner check found it
                vec![pair.base, pair.quote]
            }
            Subject::NewPair(base, quote) => {
                if let Some(past) = [base, quote].into_iter().find(|&t| t as usize >= pairs.tokens.len()) {
                    return Err(DeployRefusal::Index(TAG_NO_TOKEN, past));
                }
                vec![base as usize, quote as usize]
            }
        };
        // a link to an outcome that has no record still counts, so its presence does not matter
        let outcome = |t| {
            token_class(t, &self.outcome_fixed, |t| self.outcome_links.get(t).copied(), |_| true).is_classified()
        };
        if tokens.into_iter().any(outcome) {
            return Err(DeployRefusal::Text(TAG_OUTCOME, OUTCOME_TOKEN));
        }
        Ok(())
    }

    /// The `registerSpot` arm `0x29489dd`, after the checks.
    pub fn register_spot(
        &self,
        pairs: &mut SpotPairs,
        spot: &mut SpotClearinghouse,
        quote_tokens: &QuoteTokenState,
        by: Registrant,
        tokens: (u64, u64),
        now: Moment,
    ) -> Result<Result<Registered, DeployRefusal>, String> {
        if let Err(refusal) = self.admit(pairs, by, &SpotDeploy::RegisterSpot { tokens })? {
            return Ok(Err(refusal));
        }
        let tokens = (tokens.0 as usize, tokens.1 as usize);
        Ok(pairs.register_spot(spot, quote_tokens, by, tokens, now)?.map_err(DeployRefusal::Pair))
    }

    /// The `genesis` arm `0x2948bcb` with `0x2c52480` and `0x3bf5120`, after the checks: credit what
    /// the staged genesis pays, set the token's max supply, and start its USDC books at the price that
    /// makes the supply worth [`GENESIS_NOTIONAL`]. The staged genesis stays. One event per user, by
    /// address. `credited` is exchange `+0x610`, the tokens each user was ever credited with
    /// (`0x3c003c0`). `Err` is a #115 panic, or another action.
    pub fn genesis(
        &self,
        pairs: &mut SpotPairs,
        state: Genesis<'_>,
        credited: &mut BTreeMap<Address, BTreeSet<usize>>,
        by: Registrant,
        action: &SpotDeploy<'_>,
    ) -> Result<Result<Vec<GenesisEvent>, DeployRefusal>, String> {
        if let Err(refusal) = self.admit(pairs, by, action)? {
            return Ok(Err(refusal));
        }
        let SpotDeploy::Genesis { token, max_supply, no_hyperliquidity } = action else {
            return Err("not a genesis".into());
        };
        let token = *token as usize; // the owner check found its row
        if max_supply.len() > MAX_TEXT {
            return Ok(Err(DeployRefusal::Tag(TAG_TEXT_TOO_LONG))); // before the token is looked at
        }
        let Genesis { spot, native, delegations, chain } = state;
        let refused = |error| genesis_refusal(error).map(Err);
        if let Err(error) = spot.validate_token_before_genesis(token) {
            return refused(error);
        }
        let supply = match integer(max_supply) {
            Ok(supply) => supply,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let paid = spot
            .validate_genesis_supply_and_hyperliquidity(token, supply, *no_hyperliquidity, chain != 0)
            .and_then(|()| spot.genesis_payout(token, native, |user| delegated(delegations, user)));
        let paid = match paid {
            Ok(paid) => paid,
            Err(error) => return refused(error),
        };

        let decimals: Vec<TokenDecimals> = spot
            .tokens
            .iter()
            .map(|t| TokenDecimals { sz_decimals: t.sz_decimals, wei_decimals: t.wei_decimals })
            .collect();
        let spec = &spot.tokens[token];
        let lot = spec.wei_per_lot().map_err(|e| format!("{e:?}"))?;
        // 0x46aa2e0: at least 1, and 0 if the product overflows even after dividing first
        let price = match GENESIS_NOTIONAL.checked_mul(lot) {
            Some(product) => (product / supply).max(1),
            None => (GENESIS_NOTIONAL / supply).checked_mul(lot).map_or(0, |price| price.max(1)),
        };
        let (name, unit) = (spec.name.clone(), 10f64.powi(spec.wei_decimals.into()));
        let mut events = Vec::with_capacity(paid.len());
        for (&user, &wei) in &paid {
            credited.entry(user).or_default().insert(token);
            let balance = spot.user_states.entry(user).or_default().entry(token).or_default();
            let entry = |wei| scaled_mul_div(wei, token, price, &decimals).ok().flatten();
            balance.apply_delta(token, false, wei, true, entry).map_err(|e| format!("{e:?}"))?;
            events.push(GenesisEvent { user, token_name: name.clone(), amount: wei as f64 / unit });
        }
        spot.token_to_max_supply.insert(token, supply);
        if price != 0 {
            for &listed in &pairs.tokens[token].listed {
                let pair = pairs.pairs.get(listed).ok_or("no such pair (l1/src/spot_meta.rs:590:25)")?;
                if pair.quote == 0 {
                    pairs.books.get_mut(listed).ok_or("no book for a pair (l1/src/books.rs:19:47)")?.px = price;
                }
            }
        }
        Ok(Ok(events))
    }

    /// The `userGenesis` arm `0x2948b01` with `0x2c55a20`, after the checks: add balances, shares for
    /// existing tokens' holders, or blacklist changes to the staged genesis. `owned` tells a vault
    /// (exchange `+0xa18`) or a sub-account (`+0x3ca0`). `Err` is a #115 panic, or another action.
    pub fn user_genesis(
        &self,
        pairs: &SpotPairs,
        state: Genesis<'_>,
        owned: impl Fn(&Address) -> bool,
        by: Registrant,
        action: &SpotDeploy<'_>,
    ) -> Result<Result<(), DeployRefusal>, String> {
        if let Err(refusal) = self.admit(pairs, by, action)? {
            return Ok(Err(refusal));
        }
        let SpotDeploy::UserGenesis { token, user_and_wei, existing_token_and_wei, blacklist_users } = action else {
            return Err("not a userGenesis".into());
        };
        let token = *token as usize; // the owner check found its row
        let Genesis { spot, native, delegations, chain } = state;
        let refused = |error| genesis_refusal(error).map(Err);
        let text = |text| Ok(Err(DeployRefusal::Text(TAG_TEXT, text)));
        if let Err(error) = spot.validate_token_before_genesis(token) {
            return refused(error);
        }
        if blacklist_users.is_some() && chain == 3 {
            return Ok(Err(DeployRefusal::Tag(TAG_NO_BLACKLIST)));
        }
        let blacklist = blacklist_users.as_deref();
        if [user_and_wei.len(), existing_token_and_wei.len(), blacklist.map_or(0, <[_]>::len)]
            .iter()
            .any(|&rows| rows > MAX_GENESIS_ROWS)
        {
            return Ok(Err(DeployRefusal::Tag(TAG_TEXT_TOO_LONG)));
        }
        // 0x2c55a9b: the zero address is not limited
        if by.sender != [0; 20] {
            let users = user_and_wei.iter().map(|&(user, _)| user);
            let existing = existing_token_and_wei.iter().map(|&(token, _)| token as usize);
            match spot.genesis_fits_limits(token, users, existing) {
                Ok(true) => {}
                Ok(false) => return text(GENESIS_LIMITS),
                Err(error) => return refused(error),
            }
        }
        // the amounts do not matter here
        let users: Vec<(Address, u64)> = user_and_wei.iter().map(|&(user, _)| (user, 0)).collect();
        let existing: Vec<(usize, u64)> = existing_token_and_wei.iter().map(|&(t, _)| (t as usize, 0)).collect();
        if let Err(error) = spot.validate_token_genesis_update(token, &users, &existing, blacklist) {
            return refused(error);
        }
        if users.iter().any(|(user, _)| owned(user)) {
            return text(OWNED_ACCOUNT);
        }

        let mut users = Vec::with_capacity(user_and_wei.len());
        for &(user, wei) in user_and_wei {
            match integer(wei) {
                Ok(wei) => users.push((user, wei)),
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        let mut existing = Vec::with_capacity(existing_token_and_wei.len());
        for &(id, wei) in existing_token_and_wei {
            let id = id as usize;
            if id >= spot.tokens.len() {
                return Ok(Err(DeployRefusal::Tag(TAG_NO_TOKEN)));
            }
            if !spot.token_to_max_supply.contains_key(&id) {
                return text(NO_MAX_SUPPLY);
            }
            let wei = match integer(wei) {
                Ok(wei) => wei,
                Err(refusal) => return Ok(Err(refusal)),
            };
            // 0x2c56197: the shares must be possible with today's holders; they are not kept
            if let Err(error) = spot.genesis_shares(token, id, wei, native, |user| delegated(delegations, user)) {
                return refused(error);
            }
            existing.push((id, wei));
        }
        spot.stage_genesis_balances(token, &users, &existing);
        if let Some(blacklist) = blacklist {
            spot.stage_genesis_blacklist(token, blacklist);
        }
        Ok(Ok(()))
    }

    /// The arms `setFullName` `0x2948c1a`, `enableFreezePrivilege` `0x29489b9`, `freezeUser`
    /// `0x2948a11` and `revokeFreezePrivilege` `0x2948d9d`, after the checks. `Err` is a #115 panic,
    /// or another action.
    pub fn switch_token(
        &self,
        pairs: &SpotPairs,
        state: TokenSwitches<'_>,
        by: Registrant,
        action: &SpotDeploy<'_>,
    ) -> Result<Result<Option<Cancels>, DeployRefusal>, String> {
        if let Err(refusal) = self.admit(pairs, by, action)? {
            return Ok(Err(refusal));
        }
        let Subject::Token(token) = subject(action) else {
            return Err("not an action on one token".into());
        };
        let token = token as usize; // the owner check found its row
        let TokenSwitches { full_name, frozen, quote_tokens, max_supplies } = state;
        let refused = |tag, text| Ok(Err(DeployRefusal::Text(tag, text)));
        match action {
            SpotDeploy::SetFullName { full_name: name, .. } => {
                if name.len() > MAX_TEXT {
                    return Ok(Err(DeployRefusal::Tag(TAG_TEXT_TOO_LONG)));
                }
                // 0x2c541b7: a name that is set, even an empty one, stays
                if full_name.is_some() {
                    return refused(TAG_TEXT, FULL_NAME_SET);
                }
                if !(1..=MAX_FULL_NAME).contains(&name.len()) {
                    return refused(TAG_TEXT, FULL_NAME_LENGTH);
                }
                *full_name = Some(name.to_string());
            }
            SpotDeploy::EnableFreezePrivilege { .. } => {
                // 0x2c56b85: after its genesis only an enabled quote token may still get it; USDC
                // counts as past its genesis
                let quote = quote_tokens.status.get(&token).is_some_and(|&status| status != 1);
                if (token == 0 || max_supplies.contains_key(&token)) && !quote {
                    return Ok(Err(DeployRefusal::Tag(TAG_AFTER_GENESIS)));
                }
                if token == 0 {
                    return Ok(Err(DeployRefusal::Tag(TAG_NOT_ELIGIBLE)));
                }
                // 0x2c56d43: a token that has the privilege loses its frozen users
                *frozen = Some(BTreeSet::new());
            }
            SpotDeploy::FreezeUser { user, freeze, .. } => {
                let Some(frozen) = frozen else {
                    return refused(TAG_TEXT, NO_FREEZE_PRIVILEGE);
                };
                if !freeze {
                    frozen.remove(user);
                } else if frozen.len() >= MAX_FROZEN {
                    return refused(TAG_TEXT, TOO_MANY_FROZEN); // even for a user already in it
                } else {
                    frozen.insert(*user);
                    let listed = pairs.tokens[token].listed.clone();
                    if let Some(spot) = listed.iter().find(|&&spot| spot >= pairs.books.len()) {
                        return Err(format!("no book for pair {spot} (l1/src/books.rs:19:47)"));
                    }
                    return Ok(Ok(Some(Cancels { user: *user, pairs: listed })));
                }
            }
            SpotDeploy::RevokeFreezePrivilege { .. } => {
                if frozen.as_ref().is_some_and(|frozen| !frozen.is_empty()) {
                    return refused(TAG_TEXT, STILL_FROZEN);
                }
                *frozen = None;
            }
            _ => return Err("not one of the four switches".into()),
        }
        Ok(Ok(None))
    }

    /// The arms `requestEvmContract` `0x2948dce`, `setTokenAnnotation` `0x2948e1c` and
    /// `setDeployerLabel` `0x2948dfc`, after the checks. `name_used` stands for the names besides the
    /// labels that `0x446a8e0` searches. `Err` is a #115 panic, or another action.
    pub fn store_record(
        &self,
        pairs: &SpotPairs,
        records: &mut TokenRecords,
        (chain, now): (u8, ExchangeTime),
        name_used: impl Fn(&str) -> bool,
        by: Registrant,
        action: &SpotDeploy<'_>,
    ) -> Result<Result<(), DeployRefusal>, String> {
        if let Err(refusal) = self.admit(pairs, by, action)? {
            return Ok(Err(refusal));
        }
        let refused = |text| Ok(Err(DeployRefusal::Text(TAG_TEXT, text)));
        match action {
            SpotDeploy::RequestEvmContract { token, address, evm_extra_wei_decimals } => {
                let token = *token as usize; // the owner check found its row
                if chain == 3 && !records.evm_requests_open {
                    return Ok(Err(DeployRefusal::Tag(TAG_NO_EVM_REQUESTS)));
                }
                // 0x2c542ac looks at every token, this one too
                if records.evm_contracts.values().any(|used| used == address) {
                    return refused(EVM_CONTRACT_USED);
                }
                if records.evm_contracts.contains_key(&token) {
                    return refused(EVM_CONTRACT_SET);
                }
                if !(-2..=18).contains(evm_extra_wei_decimals) {
                    return refused(EVM_DECIMALS);
                }
                // 0x2dc8290: a later request replaces the one before
                records.evm_requests.insert(token, (*address, *evm_extra_wei_decimals));
            }
            SpotDeploy::SetTokenAnnotation { token, annotation } => {
                let token = *token as usize;
                // 0x3be2390, the limits of `setPerpAnnotation`
                if annotation.category.len() > 15
                    || annotation.description.len() > 400
                    || annotation.display_name.is_some_and(|name| name.len() > 9)
                    || annotation.keywords.len() > 2
                    || annotation.keywords.iter().any(|word| word.len() > 10)
                {
                    return Ok(Err(DeployRefusal::Tag(TAG_TEXT_TOO_LONG)));
                }
                // 0x3c4a4b4: exactly a day later is late enough
                let day = std::time::Duration::from_secs(86_400);
                if records.annotations.get(&token).is_some_and(|old| now < old.updated_at.deadline(day)) {
                    return refused(ANNOTATION_TOO_SOON);
                }
                let row = Annotation {
                    category: annotation.category.to_string(),
                    description: annotation.description.to_string(),
                    display_name: annotation.display_name.map(str::to_string),
                    keywords: annotation.keywords.iter().map(|word| word.to_string()).collect(),
                    updated_at: now,
                };
                records.annotations.insert(token, row);
            }
            SpotDeploy::SetDeployerLabel { label } => {
                if label.len() > MAX_TEXT {
                    return Ok(Err(DeployRefusal::Tag(TAG_TEXT_TOO_LONG)));
                }
                match check_dex_short_name(label) {
                    DexNameStatus::InvalidLength => return refused(LABEL_LENGTH),
                    DexNameStatus::Canonical => return refused(LABEL_CANONICAL),
                    DexNameStatus::InvalidCharacters => return refused(LABEL_CHARACTERS),
                    DexNameStatus::Accepted => {}
                }
                let labels = &mut records.deployer_labels;
                if *label == "spot" || name_used(label) || labels.values().any(|used| used == label) {
                    return refused(LABEL_USED);
                }
                if labels.contains_key(&by.sender) {
                    return refused(LABEL_SET);
                }
                labels.insert(by.sender, label.to_string());
            }
            _ => return Err("not an action that stores a record".into()),
        }
        Ok(Ok(()))
    }
}

/// The tag and text a genesis refusal leaves the handler with. `Err` is a #115 panic.
fn genesis_refusal(error: SpotClearinghouseError) -> Result<DeployRefusal, String> {
    match error {
        SpotClearinghouseError::GenesisFailed(text) => Ok(DeployRefusal::Text(TAG_AFTER_GENESIS, text)),
        SpotClearinghouseError::GenesisUpdateRejected(text) => Ok(DeployRefusal::Text(TAG_TEXT, text)),
        SpotClearinghouseError::InvalidToken(_) => Ok(DeployRefusal::Tag(TAG_NO_TOKEN)),
        other => Err(format!("{other:?}")),
    }
}

/// An amount of an action, at most [`MAX_TEXT`] bytes, as `u64::from_str` reads it.
fn integer(text: &str) -> Result<u64, DeployRefusal> {
    if text.len() > MAX_TEXT {
        return Err(DeployRefusal::Tag(TAG_TEXT_TOO_LONG));
    }
    text.parse::<u64>().map_err(|error| {
        let kind = match error.kind() {
            IntErrorKind::Empty => 0,
            IntErrorKind::PosOverflow => 2,
            _ => 1,
        };
        DeployRefusal::Index(TAG_NOT_INTEGER, kind)
    })
}

/// `0x2c58950`: the token, or the base token of the pair, must be the sender's. The zero address
/// and a validator's signer stand for "no deployer", so they act for the tokens that have none.
/// `registerSpot` leaves this to the registration.
fn owner(pairs: &SpotPairs, by: Registrant, subject: &Subject) -> Result<Result<(), DeployRefusal>, String> {
    let token = match *subject {
        Subject::None | Subject::NewPair(..) => return Ok(Ok(())),
        Subject::AnyDeployed => {
            // compared as it is: here neither the zero address nor a validator is special
            let any = pairs.tokens.iter().any(|row| row.deployer == Some(by.sender));
            return Ok(any.then_some(()).ok_or(DeployRefusal::Text(0xee, NO_DEPLOYED_TOKEN)));
        }
        Subject::Token(token) => {
            if token as usize >= pairs.tokens.len() {
                return Ok(Err(DeployRefusal::Tag(TAG_NO_TOKEN)));
            }
            token as usize
        }
        Subject::Pair(spot) => {
            if spot >= u64::MAX / 20 {
                return Ok(Err(DeployRefusal::Index(TAG_PAIR_RANGE, spot)));
            }
            match pairs.pairs.get(spot as usize).filter(|_| spot < PAIR_INDICES) {
                Some(pair) => pair.base,
                None => return Ok(Err(DeployRefusal::Index(TAG_NO_PAIR, spot))),
            }
        }
    };
    let row = pairs.tokens.get(token).ok_or("token past the token rows (l1/src/spot_meta.rs:119:33)")?;
    let sender = (!by.validator && by.sender != [0; 20]).then_some(by.sender);
    Ok((row.deployer == sender).then_some(()).ok_or(DeployRefusal::Tag(TAG_NOT_DEPLOYER)))
}

#[cfg(test)]
#[path = "spot_deploy/tests.rs"]
mod tests;
