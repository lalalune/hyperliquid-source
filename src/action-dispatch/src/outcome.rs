//! Outcome deployment (arms 88 and 90). The name lookup, operation authorization and
//! exchange class test use three different keys at 0x283c2d0.
use crate::selection::{
    load, ActionView, DispatchError,
    DispatchError::{
        InvalidRows, OutcomeMessage, OutcomeStatus, Rejected, UnknownOutcome, UnknownQuestion,
    },
    HandlerArgs, HandlerContext,
};
use crate::l1_vote::{TemplateKey, VoteText};
use action_wire::Address;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

mod making;
mod registration;
mod user;
mod venue;
mod vote;
pub use making::{token_address, Alert, Exchange, NewToken, OutcomeEvent};
pub use rust_decimal::Decimal;
pub use registration::Registry;
pub use user::{Leg, UserOutcome};
pub use vote::VoteStep;

const ZERO: Address = [0; 20];

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct Venue {
    pub name: Vec<u8>,
    pub active: bool,
    /// The clock copied at activation (+0x40), required for deactivation.
    pub activated: Option<crate::set_referrer::Moment>,
    /// Keys are the permission bytes at 0x469ecc6.
    pub sub_deployers: BTreeMap<u8, BTreeSet<Address>>,
}

/// Three states of the outcome byte at +0x78. State 2 is rejected by the
/// direct ownership check. The question path tests only the low bit.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Owner {
    #[default]
    Canonical,
    Deployed(Address),
    Unset,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub owner: Owner,
    pub name: Vec<u8>,
    pub description: Vec<u8>,
    pub sides: [Vec<u8>; 2],
    /// Token indices at +0x18 and +0x38 in the outcome row.
    pub tokens: [usize; 2],
    /// The bits of the double at +0x70. A new outcome of a question has that
    /// of the fallback, other new ones zero.
    #[serde(default)]
    pub fee_scale: u64,
}

#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Question {
    pub name: Vec<u8>,
    pub description: Vec<u8>,
    /// ID at question +0x30 used for the ownership check.
    pub fallback: u64,
    /// The set at +0x38, excluding the fallback.
    pub remaining: BTreeSet<u64>,
}

#[derive(Default, Debug)]
pub struct State {
    pub paused: bool,
    /// +0x2a9, tested before +0x2a8 in 0x283b5b0.
    pub user_enabled: bool,
    /// Shared operation depth at exchange +0x58.
    pub split_count: u64,
    /// Token +0x58 vector of pair indices used by 0x46dfab0.
    pub token_spot_pairs: BTreeMap<usize, Vec<usize>>,
    pub deployment_enabled: bool,
    /// Exchange +0x270 counts slots for all registered deployers.
    pub venue_limit: usize,
    pub venues: BTreeMap<Address, Venue>,
    /// Additional names tested at 0x446aab4, including inactive entries.
    pub other_names: BTreeSet<Vec<u8>>,
    pub outcomes: BTreeMap<u64, Outcome>,
    pub questions: BTreeMap<u64, Question>,
    /// Independent outcome-to-question index at +0x48.
    pub associations: BTreeMap<u64, u64>,
    /// By their id (+0x1f8).
    pub templates: BTreeMap<VoteText, TemplateKey>,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Settlement<'a> {
    pub id: u64,
    /// The double passed in xmm0, preserving the sign bit of zero.
    pub fraction_bits: u64,
    pub details: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settlements<'a> {
    pub deployer: Address,
    pub items: Vec<Settlement<'a>>,
}

// The register-template-group representation uses the first vector's
// capacity as the discriminant. Niche values select the other branches.
fn operation(action: &ActionView<'_>) -> Result<u8, DispatchError> {
    let word = load(action.bytes, 0x20, 8)?;
    let op = if (word as i64) < 0 {
        word ^ (1 << 63)
    } else {
        8
    };
    if op >= 13 {
        return Err(DispatchError::InvalidOutcomeOp(word));
    }
    Ok(op as u8)
}

fn check_name(name: &[u8]) -> Result<(), DispatchError> {
    if name.starts_with(b"template:") {
        return Err(OutcomeMessage("name cannot start with the template prefix"));
    }
    Ok(())
}

fn rows<'a>(
    action: &ActionView<'a>,
    offset: usize,
    stride: usize,
) -> Result<&'a [u8], DispatchError> {
    let count = load(action.bytes, offset, 8)?;
    if count > 100 {
        return Err(Rejected(0x158));
    }
    if action.rows.len() != count as usize * stride {
        return Err(InvalidRows);
    }
    Ok(action.rows)
}

// 0x3675dd0 checks both lengths before the first equality comparison.
fn check_pair(
    supplied_name: &[u8],
    supplied_description: &[u8],
    name: &[u8],
    description: &[u8],
) -> Result<(), DispatchError> {
    if name != supplied_name {
        return Err(OutcomeMessage("invalid name"));
    }
    if description != supplied_description {
        return Err(OutcomeMessage("invalid description"));
    }
    Ok(())
}

impl Venue {
    // 0x469eb80 stages all edits before testing the final cardinalities.
    fn edit(&mut self, edits: &[u8]) -> Result<(), DispatchError> {
        let mut seen = BTreeSet::new();
        let mut next = self.sub_deployers.clone();
        for row in edits.chunks_exact(22) {
            let (allowed, permission) = (row[0], row[1]);
            if allowed > 1 || permission >= 5 {
                return Err(InvalidRows);
            }
            let user: Address = row[2..].try_into().unwrap();
            if !seen.insert((permission, user)) {
                return Err(OutcomeMessage("duplicate sub-deployer"));
            }
            let users = next.entry(permission).or_default();
            if allowed == 1 {
                users.insert(user);
            } else {
                users.remove(&user);
            }
        }
        if next.values().any(|set| set.len() > 3) {
            return Err(OutcomeMessage("too many sub-deployers"));
        }
        self.sub_deployers = next;
        Ok(())
    }
}

impl State {
    fn outcome(&self, id: u64) -> Result<&Outcome, DispatchError> {
        self.outcomes.get(&id).ok_or(UnknownOutcome(id))
    }

    fn question(&self, id: u64) -> Result<&Question, DispatchError> {
        self.questions.get(&id).ok_or(UnknownQuestion(id))
    }

    fn authorize(
        &self,
        caller: Address,
        action: &ActionView<'_>,
    ) -> Result<Address, DispatchError> {
        let name = action.bounded_string(8, 100)?;
        if name.is_empty() {
            return if caller == ZERO {
                Ok(ZERO)
            } else {
                Err(Rejected(0xef))
            };
        }
        let (&owner, venue) = self
            .venues
            .iter()
            .find(|(_, v)| v.name == name)
            .filter(|(_, v)| v.active)
            .ok_or(OutcomeMessage("invalid venue"))?;
        let permission = match operation(action)? {
            op @ (2 | 3) => {
                let record = if op == 2 {
                    let record = self.outcome(load(action.bytes, 0xb8, 8)?)?;
                    if record.owner == Owner::Unset {
                        return Err(OutcomeStatus(8));
                    }
                    record
                } else {
                    let q = self.question(load(action.bytes, 0x58, 8)?)?;
                    self.outcomes.get(&q.fallback).ok_or(OutcomeStatus(8))?
                };
                let expected = match record.owner {
                    Owner::Deployed(key) => key,
                    Owner::Canonical | Owner::Unset => ZERO,
                };
                if expected != owner {
                    return Err(Rejected(0xef));
                }
                op + 1
            }
            9 => 2,
            10 => 1,
            11 => 0,
            12 if caller == owner => return Ok(owner),
            _ => return Err(Rejected(0xef)),
        };
        if owner != caller
            && !venue
                .sub_deployers
                .get(&permission)
                .is_some_and(|users| users.contains(&caller))
        {
            return Err(Rejected(0xef));
        }
        Ok(owner)
    }

    // 0x2c5ecb0. Offsets are relative to the first string of the settlement.
    fn settlement<'a>(
        &self,
        action: &ActionView<'a>,
        bytes: &[u8],
        base: usize,
    ) -> Result<Settlement<'a>, DispatchError> {
        let field = |offset, limit| {
            action.detached_string(base + offset, load(bytes, offset + 16, 8)?, limit)
        };
        let id = load(bytes, 0x90, 8)?;
        let outcome = self.outcome(id)?;
        check_pair(
            field(0x30, 100)?,
            field(0x48, 3000)?,
            &outcome.name,
            &outcome.description,
        )?;
        let sides = [field(0x60, 100)?, field(0x78, 100)?];
        if sides != [outcome.sides[0].as_slice(), outcome.sides[1].as_slice()] {
            return Err(OutcomeMessage("invalid side names"));
        }
        let text =
            std::str::from_utf8(field(0, 100)?).map_err(|_| DispatchError::InvalidText(base))?;
        let fraction = crate::accounts::decimal_f64(text)?;
        let mut details = field(0x18, 3000)?;
        if matches!(outcome.owner, Owner::Deployed(_)) {
            if !details.is_empty() {
                return Err(OutcomeMessage("details must be empty"));
            }
            details = b"template";
        }
        Ok(Settlement {
            id,
            fraction_bits: fraction.to_bits(),
            details,
        })
    }

    // 0x2784fc0 collects converted values into an ordered map. The
    // cardinality check precedes the price and coverage checks at 0x2c5be90.
    fn question_settlements<'a>(
        &self,
        question: &Question,
        action: &ActionView<'a>,
    ) -> Result<Vec<Settlement<'a>>, DispatchError> {
        let entries = rows(action, 0x70, 0x98)?.chunks_exact(0x98);
        let count = entries.len();
        let mut ordered = BTreeMap::new();
        for (i, row) in entries.enumerate() {
            let item = self.settlement(action, row, action.bytes.len() + i * 0x98)?;
            ordered.insert(item.id, item);
        }
        if ordered.len() != count {
            return Err(OutcomeMessage("invalid settle outcomes"));
        }
        let mut winner = None;
        let mut items = Vec::with_capacity(count);
        for (_, mut item) in ordered {
            if !question.remaining.contains(&item.id) {
                return Err(OutcomeMessage("invalid question settlement outcome"));
            }
            match f64::from_bits(item.fraction_bits) {
                0.0 => {
                    item.fraction_bits = 0;
                    items.push(item);
                }
                1.0 if winner.is_none() => winner = Some(item),
                1.0 => return Err(OutcomeMessage("invalid question settlement fraction")),
                _ => {
                    return Err(OutcomeMessage(
                        "question outcomes must be settled to exactly 0 or 1",
                    ))
                }
            }
        }
        items.push(winner.ok_or(OutcomeMessage("question settlement must have a winner"))?);
        if items.len() != question.remaining.len() {
            return Err(OutcomeMessage(
                "question settlement must include all remaining outcomes",
            ));
        }
        Ok(items)
    }

    // 0x3c08e50. The associated question is read again for each settlement.
    fn fallback(&self, item: &Settlement<'_>) -> Result<Option<u64>, DispatchError> {
        let price = f64::from_bits(item.fraction_bits);
        if !(0.0..=1.0).contains(&price) {
            return Err(OutcomeMessage("invalid settlement price"));
        }
        let Some(id) = self.associations.get(&item.id) else {
            return Ok(None);
        };
        let question = self.questions.get(id).ok_or(OutcomeStatus(8))?;
        if question.fallback == item.id {
            return Err(OutcomeMessage("cannot settle fallback outcome"));
        }
        if price == 0.0 {
            return Ok(None);
        }
        if price != 1.0 {
            return Err(OutcomeMessage(
                "question outcomes must be settled to exactly 0 or 1",
            ));
        }
        if question.remaining.len() != 1 {
            return Err(OutcomeMessage(
                "cannot settle to 1 until all other outcomes are settled to 0",
            ));
        }
        Ok(Some(question.fallback))
    }

    /// Run the loop at 0x2c5c997, or its single-item counterpart. The
    /// continuation owns the effects of 0x2c20a90, including updates to
    /// the set of remaining outcomes. A failure preserves earlier effects.
    pub fn settle(
        &mut self,
        batch: Settlements<'_>,
        restricted: &mut BTreeSet<Address>,
        mut apply: impl FnMut(&mut Self, Settlement<'_>) -> u8,
        mut diagnostic: impl FnMut(&Self, u32),
    ) -> Result<(), DispatchError> {
        for item in batch.items {
            let fallback = self.fallback(&item)?;
            let mut status = apply(self, item);
            if status == 0x25 {
                if let Some(id) = fallback {
                    status = apply(
                        self,
                        Settlement {
                            id,
                            fraction_bits: 0,
                            details: &[],
                        },
                    );
                }
            }
            self.finish_status(batch.deployer, status, restricted, &mut diagnostic)?;
        }
        Ok(())
    }

    pub(crate) fn deploy<'a>(
        &mut self,
        caller: Address,
        action: &ActionView<'a>,
        context: &HandlerContext,
    ) -> Result<Option<HandlerArgs<'a>>, DispatchError> {
        let deployer = self.authorize(caller, action)?;
        if deployer != ZERO && !self.deployment_enabled {
            return Err(OutcomeMessage("deployment disabled"));
        }
        context.check_transfer_class(&deployer)?;
        if self.paused {
            return Err(OutcomeStatus(7));
        }
        let operation = operation(action)?;
        match operation {
            0 | 1 | 5 => {
                check_name(action.bounded_string(0x28, 100)?)?;
                if operation == 1 {
                    check_name(action.bounded_string(0x58, 100)?)?;
                    for (i, row) in rows(action, 0x98, 0x30)?.chunks_exact(0x30).enumerate() {
                        check_name(action.detached_string(
                            action.bytes.len() + i * 0x30,
                            load(row, 16, 8)?,
                            100,
                        )?)?;
                    }
                }
            }
            2 => {
                let item = self.settlement(action, &action.bytes[0x28..], 0x28)?;
                self.fallback(&item)?;
                return Ok(Some(HandlerArgs::SettleOutcomes(Settlements {
                    deployer,
                    items: vec![item],
                })));
            }
            3 => {
                let question = self.question(load(action.bytes, 0x58, 8)?)?;
                check_pair(
                    action.bounded_string(0x28, 100)?,
                    action.bounded_string(0x40, 3000)?,
                    &question.name,
                    &question.description,
                )?;
                let items = self.question_settlements(question, action)?;
                return Ok(Some(HandlerArgs::SettleOutcomes(Settlements {
                    deployer,
                    items,
                })));
            }
            4 | 6 => {
                let id = load(action.bytes, 0x40, 8)?;
                let description = if operation == 4 {
                    &mut self
                        .outcomes
                        .get_mut(&id)
                        .ok_or(UnknownOutcome(id))?
                        .description
                } else {
                    &mut self
                        .questions
                        .get_mut(&id)
                        .ok_or(UnknownQuestion(id))?
                        .description
                };
                *description = action.bounded_string(0x28, 3000)?.to_vec();
                return Ok(None);
            }
            12 => {
                let edits = rows(action, 0x38, 22)?;
                self.venues
                    .get_mut(&deployer)
                    .ok_or(Rejected(0xef))?
                    .edit(edits)?;
                return Ok(None);
            }
            _ => {}
        }
        Ok(Some(HandlerArgs::OutcomeDeploy {
            deployer,
            operation,
            body: &action.bytes[0x20..],
        }))
    }
}
