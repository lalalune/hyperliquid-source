//! Signed actions carried by a local block.
//!
//! Recovery, nonce and expiry checks and their order are those of node #115
//! (`0x3713300`, `0x54848e0`). A failure there rejects one action and the next
//! still runs. An action whose effects this engine does not implement refuses
//! the whole block before anything changes, because skipping it would give a
//! wrong state without an error.
//!
//! The payload framing is local. The batch inside it is the #115 record form.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use action_wire::eip712::ChainSelector;
use action_wire::nonce_set::NonceRing;
use action_wire::replay::{
    ActionWeight, BlockClock, ExpiryUsage, ReplayAdmission, ReplayCounters,
};
use action_wire::user::orders::{OrderAction, OrderId};
use action_wire::user::{ContainerMode, NamedAction, SignedAction, SignedActionError};
use action_wire::{ActionContext, Address};
use chrono::{DateTime, Datelike, Timelike};
use global_constants::ChainName;
use node115_assets::qtys::NoopOverflowSink;
use node115_consensus::{RecoveryContext, verification_primitives};
use node115_orderbook::matching::CancelError;

use crate::ledgers::{Ledgers, put, take};

/// Blocks without this prefix carry opaque bytes, which are only hashed.
const MAGIC: [u8; 8] = *b"HLNACT01";
/// `0x2608ee0` and `0x250f370` refuse more rows than this.
const MAX_CANCELS: usize = 10_000;
const TAG_TOO_LONG: u16 = action_dispatch::limits::LENGTH_ERROR;

/// What became of one action, in block order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionResult {
    /// Not executed, with the #115 error tag.
    Rejected(u16),
    Noop,
    /// One entry per requested order. A failed row does not stop the others.
    Cancelled(Vec<Result<u64, CancelError>>),
}

/// Payload of a block at `time_ms` with these actions.
pub fn encode_payload(time_ms: u64, actions: &[SignedAction<'_>]) -> Option<Vec<u8>> {
    let batch = SignedAction::encode_batch(actions, ContainerMode::Map)?;
    Some([&MAGIC[..], &time_ms.to_le_bytes(), &batch].concat())
}

#[derive(Debug)]
enum Step {
    Noop,
    Cancel(Vec<(u32, OrderId)>),
}

#[derive(Debug)]
struct Planned {
    context: ActionContext,
    signer: Result<Address, u16>,
    step: Step,
}

/// A block payload that this engine can execute in full.
#[derive(Debug)]
pub(crate) struct Plan {
    time_ms: u64,
    actions: Vec<Planned>,
}

/// State behind the replay checks. #115 keys the nonce ring by account and the
/// usage by signer. Without agents, both are the recovered address here.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ReplayLedger {
    time_ms: u64,
    counters: ReplayCounters,
    rings: BTreeMap<Address, NonceRing>,
    usage: BTreeMap<Address, ExpiryUsage>,
}

fn selector(chain: ChainName) -> ChainSelector {
    match chain {
        ChainName::Local => ChainSelector::Local,
        ChainName::Sandbox => ChainSelector::Sandbox,
        ChainName::Testnet => ChainSelector::Testnet,
        ChainName::Mainnet => ChainSelector::Mainnet,
    }
}

/// The low four bits of the date are calendar flags in #115. Nothing here reads
/// them, and they are zero.
fn clock(time_ms: u64) -> Option<BlockClock> {
    let at = DateTime::from_timestamp_millis(time_ms.try_into().ok()?)?;
    Some(BlockClock {
        date: at.year() << 13 | (at.ordinal() as i32) << 4,
        seconds: at.num_seconds_from_midnight(),
        nanos: at.nanosecond(),
    })
}

/// Read a payload and check that each action in it can be executed. Returns
/// `None` for opaque bytes. This changes nothing.
pub(crate) fn plan(
    payload: &[u8],
    chain: ChainName,
    ledgers: &Ledgers,
) -> Result<Option<Plan>, String> {
    let Some(rest) = payload.strip_prefix(&MAGIC) else {
        return Ok(None);
    };
    static CURVE: LazyLock<RecoveryContext> = LazyLock::new(|| verification_primitives().curve);
    let (time, batch) = rest.split_first_chunk().ok_or("truncated action payload")?;
    let time_ms = u64::from_le_bytes(*time);
    clock(time_ms).ok_or("block time out of range")?;
    let records = SignedAction::decode_batch(batch).ok_or("malformed action batch")?;
    let mut actions = Vec::with_capacity(records.len());
    for (index, record) in records.iter().enumerate() {
        let refuse = |reason: &str| format!("action {index}: {reason}");
        let body = NamedAction::parse(record.action).ok_or_else(|| refuse("malformed"))?;
        let name = body.variant().wire_name;
        let rows = match (name, OrderAction::decode(record.action)) {
            ("noop", _) => None,
            (_, Some(OrderAction::Cancel { cancels, f: false })) => {
                Some(cancels.iter().map(|c| (c.asset, OrderId::Numeric(c.oid))).collect())
            }
            (_, Some(OrderAction::CancelByCloid { cancels, f: false })) => {
                Some(cancels.iter().map(|c| (c.asset, OrderId::Client(c.cloid))).collect())
            }
            _ => return Err(refuse(&format!("{name} is not implemented"))),
        };
        if record.vault_address.is_some() {
            return Err(refuse("acting for another account is not implemented"));
        }
        // Trigger orders are kept without their asset, so the check that #115
        // makes first cannot be made.
        let is_trigger = |id: &OrderId| match id {
            OrderId::Numeric(oid) => ledgers.triggers.get(*oid).is_some(),
            OrderId::Client(id) => ledgers.triggers.iter().any(|order| order.cloid == Some(*id)),
        };
        if rows.iter().flatten().any(|(_, id): &(u32, OrderId)| is_trigger(id)) {
            return Err(refuse("cancelling a trigger order is not implemented"));
        }
        let signer = match record.recover_named_signer(selector(chain), &*CURVE) {
            Ok(signer) => Ok(signer),
            Err(SignedActionError::Signing(error)) => Err(error.tag()),
            Err(SignedActionError::UnsupportedBody) => return Err(refuse("malformed")),
        };
        actions.push(Planned {
            context: record.context(selector(chain)),
            signer,
            step: rows.map_or(Step::Noop, Step::Cancel),
        });
    }
    Ok(Some(Plan { time_ms, actions }))
}

impl Plan {
    pub(crate) fn run(self, ledgers: &mut Ledgers) -> Vec<ActionResult> {
        // 0x5483850 moves the clock only for a later block time.
        ledgers.replay.time_ms = ledgers.replay.time_ms.max(self.time_ms);
        let clock = clock(ledgers.replay.time_ms).expect("block times are checked in `plan`");
        self.actions.into_iter().map(|action| action.run(clock, ledgers)).collect()
    }
}

impl Planned {
    fn run(self, clock: BlockClock, ledgers: &mut Ledgers) -> ActionResult {
        let signer = match self.signer {
            Ok(signer) => signer,
            Err(tag) => return ActionResult::Rejected(tag),
        };
        let weight = match &self.step {
            Step::Noop => ActionWeight::ONE,
            Step::Cancel(rows) => ActionWeight::from_count(rows.len() as u64),
        };
        let replay = &mut ledgers.replay;
        let mut usage = replay.usage.get(&signer).copied().unwrap_or_default();
        let admitted = ReplayAdmission {
            counters: &mut replay.counters,
            ring: replay.rings.entry(signer).or_default(),
            signer,
            usage: &mut usage,
        }
        .admit(&self.context, clock, weight);
        if usage != ExpiryUsage::default() {
            replay.usage.insert(signer, usage);
        }
        if let Err(error) = admitted {
            return ActionResult::Rejected(error.tag());
        }
        let rows = match self.step {
            Step::Noop => return ActionResult::Noop,
            Step::Cancel(rows) if rows.len() > MAX_CANCELS => {
                return ActionResult::Rejected(TAG_TOO_LONG);
            }
            Step::Cancel(rows) => rows,
        };
        let sink = &mut NoopOverflowSink;
        ActionResult::Cancelled(
            rows.into_iter()
                .map(|(asset, id)| match id {
                    OrderId::Numeric(oid) => ledgers.books.cancel_order(&asset, &signer, oid, sink),
                    OrderId::Client(id) => ledgers.books.cancel_by_cloid(&asset, &signer, id, sink),
                })
                .map(|result| result.map(|order| order.oid))
                .collect(),
        )
    }
}

type UsageRow = (Address, (u64, Option<(i32, (u32, u32))>));

impl ReplayLedger {
    #[cfg(test)]
    pub fn sample() -> Self {
        let last_charge = clock(1_700_000_000_123);
        let mut rings = BTreeMap::new();
        rings.insert([1; 20], NonceRing::from_deserialized(vec![2, 3]).unwrap());
        // A refused first nonce leaves an empty ring.
        rings.insert([4; 20], NonceRing::new());
        Self {
            time_ms: 1_700_000_000_456,
            counters: ReplayCounters { attempts: 5, admitted: 6 },
            rings,
            usage: BTreeMap::from([([7; 20], ExpiryUsage { weight: 8, last_charge })]),
        }
    }

    /// All zero bytes when no block has carried actions.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, (self.time_ms, (self.counters.attempts, self.counters.admitted)));
        put(
            &mut out,
            self.rings
                .iter()
                .map(|(user, ring)| (*user, ring.iter().collect()))
                .collect::<Vec<(Address, Vec<u64>)>>(),
        );
        put(
            &mut out,
            self.usage
                .iter()
                .map(|(user, usage)| {
                    let charged = usage.last_charge.map(|at| (at.date, (at.seconds, at.nanos)));
                    (*user, (usage.weight, charged))
                })
                .collect::<Vec<UsageRow>>(),
        );
        out
    }

    pub fn decode(input: &mut &[u8]) -> Result<Self, String> {
        let (time_ms, (attempts, admitted)) = take(input)?;
        clock(time_ms).ok_or("block time out of range")?;
        let rings = take::<Vec<(Address, Vec<u64>)>>(input)?
            .into_iter()
            .map(|(user, nonces)| match NonceRing::from_deserialized(nonces) {
                Ok(ring) => Ok((user, ring)),
                Err(error) => Err(format!("{error:?}")),
            })
            .collect::<Result<_, _>>()?;
        let usage = take::<Vec<UsageRow>>(input)?
            .into_iter()
            .map(|(user, (weight, charged))| {
                let last_charge =
                    charged.map(|(date, (seconds, nanos))| BlockClock { date, seconds, nanos });
                (user, ExpiryUsage { weight, last_charge })
            })
            .collect();
        Ok(Self { time_ms, counters: ReplayCounters { attempts, admitted }, rings, usage })
    }
}
