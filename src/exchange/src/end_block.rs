//! The two action streams of #115 0x2c71250 after producer 0x29a6b90.
//! RE-010-node115-exchange-transitions records the contracted calls.

use crate::{orchestrator::Exchange, token_scaling::U256, Address};
use action_dispatch::router::RouterArm;
use std::collections::BTreeMap;

pub const SYSTEM_SPOT_SEND: u64 = 0xbf;
pub const QUEUE_END: u64 = 0xe2;

/// Live fields in each 0x48-byte record. The last four bytes are padding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemSend {
    pub context: [u8; 32],
    pub token: u64,
    pub amount: u64,
    pub recipient: Address,
}

impl SystemSend {
    /// 0x2c7187e..0x2c718fa. The suffix is big-endian even on x86-64.
    pub fn sender(&self, special_token: Option<u64>) -> Address {
        if special_token == Some(self.token) {
            return [0x22; 20];
        }
        let mut address = [0; 20];
        address[0] = 0x20;
        address[12..].copy_from_slice(&self.token.to_be_bytes());
        address
    }

    fn payload(&self) -> [u8; 36] {
        let mut bytes = [0; 36];
        bytes[..8].copy_from_slice(&self.token.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.amount.to_le_bytes());
        bytes[16..].copy_from_slice(&self.recipient);
        bytes
    }
}

/// Logical projection of a 0x128-byte row. The payload may contain opaque
/// fields. No native pointers are dereferenced by this reconstruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedAction {
    pub tag: u64,
    pub payload: [u8; 0xe8],
    pub sender: Address,
    pub context: [u8; 32],
}

#[derive(Default)]
pub struct EndBlockInput {
    pub sends: Vec<SystemSend>,
    pub queued: Vec<QueuedAction>,
    /// Logical iteration order of the last store returned by 0x29a6b90.
    pub increments: Vec<(Address, u64)>,
}

/// Observed alternatives at the return from 0x2c70160. The caller merges
/// tags 0 and 3 and keeps the earlier latch set across subsequent blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndBlockCheck {
    Latch,
    Compare(U256),
    Unchanged,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct EndBlockState {
    /// +0/+8. Count after a normally returned action.
    pub sequence: Option<u64>,
    /// +0x50 and +0x78. Also visible while the direct handler runs.
    pub dispatch_count: u64,
    pub dispatch_active: bool,
    /// +0x80/+0x88
    pub special_token: Option<u64>,
    /// +0x37b8, least significant word first.
    pub high_water: [u64; 4],
    /// +0x37da and +0x37db
    pub latched: bool,
    pub wrap_sends: bool,
    /// +0x3780 and +0x3ff8, respectively.
    pub held: BTreeMap<Address, u64>,
    pub accumulated: BTreeMap<Address, u64>,
}

/// Direct routes have passed through the central router. Wrapped requests
/// enter 0x2c69220, which may decide against invoking the central router.
#[derive(Clone, Copy, Debug)]
pub enum EndBlockRoute<'a> {
    Direct(&'static RouterArm),
    Wrapped { context: &'a [u8; 32] },
}

#[derive(Debug)]
pub struct ActionRequest<'a> {
    pub route: EndBlockRoute<'a>,
    pub tag: u64,
    pub payload: &'a [u8],
    pub sender: Address,
}

/// Logical output in 0x130-byte row order. R represents a converted reply.
#[derive(Debug, PartialEq, Eq)]
pub struct ActionReceipt<R> {
    pub tag: u64,
    pub sender: Address,
    pub reply: R,
}

#[derive(Debug, PartialEq, Eq)]
pub struct EndBlockOutput<R> {
    pub receipts: Vec<ActionReceipt<R>>,
    /// Observations of the diagnostic calls in the sum and latch branches.
    pub sum_overflows: usize,
    pub first_latch: bool,
}

fn accumulate(map: &mut BTreeMap<Address, u64>, key: Address, amount: u64) {
    let value = map.entry(key).or_default();
    *value = value.saturating_add(amount);
}

impl Exchange {
    /// Run the normal-return path from the producer's output. The check
    /// receives the saturated token-zero total. The handler supplies the
    /// converted reply and any state changes made inside its call boundary.
    pub fn end_block_actions<R>(
        &mut self,
        mut input: EndBlockInput,
        check: impl FnOnce(&mut Self, u64) -> EndBlockCheck,
        mut handle: impl FnMut(&mut Self, ActionRequest<'_>) -> R,
    ) -> EndBlockOutput<R> {
        let mut sum = 0u64;
        let mut sum_overflows = 0;
        for send in &input.sends {
            if send.token == 0 {
                let (total, overflow) = sum.overflowing_add(send.amount);
                sum_overflows += usize::from(overflow);
                sum = if overflow { u64::MAX } else { total };
            }
        }
        let mut first_latch = false;
        match check(self, sum) {
            EndBlockCheck::Latch => {
                first_latch = !self.end_state.latched;
                self.end_state.latched = true;
            }
            EndBlockCheck::Compare(U256(words)) => {
                // 0x2c7145d..0x2c71495 tests the full borrow and zero flags.
                if words
                    .iter()
                    .rev()
                    .cmp(self.end_state.high_water.iter().rev())
                    .is_gt()
                {
                    self.end_state.high_water = words;
                }
            }
            EndBlockCheck::Unchanged => {}
        }
        if self.end_state.latched {
            // 0x2317810 moves only token-zero amounts into the keyed store.
            input.sends.retain(|send| {
                if send.token != 0 {
                    return true;
                }
                accumulate(&mut self.end_state.held, send.recipient, send.amount);
                false
            });
        }
        for (key, value) in input.increments {
            accumulate(&mut self.end_state.accumulated, key, value);
        }

        let mut receipts = Vec::with_capacity(input.sends.len() + input.queued.len());
        for send in input.sends {
            let sender = send.sender(self.end_state.special_token);
            let payload = send.payload();
            let reply = if self.end_state.wrap_sends {
                self.wrapped_action(
                    sender,
                    SYSTEM_SPOT_SEND,
                    &payload,
                    &send.context,
                    &mut handle,
                )
            } else {
                self.end_state.dispatch_count = self.end_state.dispatch_count.saturating_add(1);
                self.end_state.dispatch_active = true;
                let (_, reply) = self
                    .dispatch_tag(SYSTEM_SPOT_SEND, |ex, arm| {
                        handle(
                            ex,
                            ActionRequest {
                                route: EndBlockRoute::Direct(arm),
                                tag: SYSTEM_SPOT_SEND,
                                payload: &payload,
                                sender,
                            },
                        )
                    })
                    .expect("0xbf is the SystemSpotSend arm in node #115");
                self.end_state.dispatch_active = false;
                self.advance_sequence();
                reply
            };
            receipts.push(ActionReceipt {
                sender,
                tag: SYSTEM_SPOT_SEND,
                reply,
            });
        }
        for action in input.queued {
            if action.tag == QUEUE_END {
                break;
            }
            let reply = self.wrapped_action(
                action.sender,
                action.tag,
                &action.payload,
                &action.context,
                &mut handle,
            );
            receipts.push(ActionReceipt {
                sender: action.sender,
                tag: action.tag,
                reply,
            });
        }
        EndBlockOutput {
            receipts,
            sum_overflows,
            first_latch,
        }
    }

    fn advance_sequence(&mut self) {
        self.end_state.sequence = Some(self.end_state.sequence.unwrap_or(0).saturating_add(1));
    }

    fn wrapped_action<R>(
        &mut self,
        sender: Address,
        tag: u64,
        payload: &[u8],
        context: &[u8; 32],
        handle: &mut impl FnMut(&mut Self, ActionRequest<'_>) -> R,
    ) -> R {
        let reply = handle(
            self,
            ActionRequest {
                route: EndBlockRoute::Wrapped { context },
                tag,
                payload,
                sender,
            },
        );
        // 0x2c7113b reloads the counter after the wrapped call.
        self.advance_sequence();
        reply
    }
}
