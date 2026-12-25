//! spotDeploy's handler `0x2948700`: the checks every one of its sixteen actions passes first, and
//! its `registerSpot` arm. Evidence: `research/work-items/RE-004-i3908-spot-deploy-admission`.
//!
//! Signed actions enter via `spot_deployment` and `spot_token_deployment` when their inputs are known.

use std::collections::{BTreeMap, BTreeSet};

use action_dispatch::set_referrer::Moment;
use action_dispatch::spot_classes::token_class;
use action_wire::user::nested::SpotDeploy;
use clearinghouse::spot_clearinghouse::SpotClearinghouse;

use crate::quote_tokens::QuoteTokenState;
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
