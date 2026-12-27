//! Vault ledger events: what node #115's recording vault transfer body A (`0x5594f60`) hands to the
//! recording sink `0x51fb310`, and what the sink and its recorder `0x51ca4e0` keep.
//!
//! Evidence: `research/work-items/RE-010-node115-vault-ledger-events` (real-byte runs of A from
//! `0x55958d7` and `0x5596b49`, of `0x51fb310`/`0x51ca4e0`, of the LedgerDelta serializer
//! `0x53d2ff0`, and of `0x421dc00`'s arithmetic branch). The 32-byte context value comes from
//! `RE-005-node115-event-context-id` (crate `node115-event-context-id`).
//!
//! What is modelled:
//! - the three LedgerDelta variants A produces, as their exact 0xb0-byte images (niche words
//!   `2^63+4`, `2^63+5`, `2^63+7` at +0, fields at the serializer's offsets). A forwards the
//!   move-core or split result buffer verbatim, so bytes past the written fields are whatever that
//!   buffer held: [`write_image`](LedgerDelta::write_image) leaves them alone;
//! - the order of A's sink calls: deposit `[vaultDeposit]`; withdrawal `[vaultLeaderCommission]`
//!   (only when the split's leader option is present) then `[vaultWithdraw]`; nothing when the
//!   result head is `2^63+0x19` (move-core Err, or the split's empty or Err result);
//! - the sink's rule: discard when the word at receiver `+0x798` is `2^63`; otherwise read the clock
//!   and pass one 0xf8-byte row to the recorder, which appends it in vector mode.
//!
//! - vault creation (`RE-010-node115-vault-create-ledger-event`): the create body `0x559ac10` records
//!   one `vaultCreate` (`2^63+3`) at `0x559baf2` for `[creator, vault]`; its `fee` is 10000.0 when the
//!   flag byte that is also `Vault::new`'s `r8` is 0 and 0.0 otherwise. Every #115 entry passes 0
//!   (the packet's `static.flag_domain`), so the 0.0 side models body code #115 never reaches.
//!   `Vault::new` drops the move core's `vaultDeposit`, so creation records no deposit event.
//!
//! - vault distribution (`RE-001-i3925-vaults-router-receivers`): the recording body
//!   `0x54a53c0` sends one event per converted delta, including zero, for a single address.
//!
//! Not modelled: the recorder's writers `0x4e3c5a0` (mode 0) and `0x4e3be20` (timed modes with a
//! non-zero length), the consumer of the recorded rows, allocation failure and unwinding.

use crate::deposit::{MoveOutcome, MoveRequest};
use crate::split::SplitOutcome;
use crate::Address;

/// Niche base of the LedgerDelta and result enums (`index = word ^ 2^63`).
pub const NICHE: u64 = 1 << 63;
/// `vaultCreate` (LedgerDelta index 3), built by the three create bodies (`0x559b9ff add rax,3`).
pub const VAULT_CREATE_TAG: u64 = NICHE + 3;
/// `vaultDeposit` (LedgerDelta index 4); also the move core's success head.
pub const VAULT_DEPOSIT_TAG: u64 = NICHE + 4;
/// `vaultWithdraw` (LedgerDelta index 5); also the split body's success head.
pub const VAULT_WITHDRAW_TAG: u64 = NICHE + 5;
/// `vaultDistribution` (LedgerDelta index 6), passed to the sink at `0x54a5ddc`.
pub const VAULT_DISTRIBUTION_TAG: u64 = NICHE + 6;
/// `vaultLeaderCommission` (LedgerDelta index 7); the split's leader option when present.
pub const VAULT_LEADER_COMMISSION_TAG: u64 = NICHE + 7;
/// Head A compares against (`0x5595a67`, `0x5596c2c`) and the split's absent leader option
/// (`0x5596c52`): no event follows it.
pub const EMPTY_TAG: u64 = NICHE + 0x19;

/// Size of one LedgerDelta image (`0x51fb3fa mov edx,0xb0`).
pub const DELTA_LEN: usize = 0xb0;
/// Bytes of A's frame holding the split result that A reads (`rsp+0x290..+0x3f8`): the
/// `vaultWithdraw` at `+0`, the kept amount at `+0xb0`, the leader option from `+0xb8`.
pub const SPLIT_FRAME_LEN: usize = 0x168;
/// Offset of the leader option inside [`SPLIT_FRAME_LEN`].
pub const LEADER_OPTION_AT: usize = 0xb8;
/// Size of one recorded row (`0x51ca541 imul rax,r14,0xf8`).
pub const ROW_LEN: usize = 0xf8;
/// Bytes of a row that `0x51fb310` writes; `+0xf4..+0xf8` is never written.
pub const ROW_WRITTEN_LEN: usize = 0xf4;

/// Sink call that records `vaultDeposit` and `vaultWithdraw` (shared block `0x5595df0`).
pub const SITE_SHARED: u64 = 0x5595fcc;
/// Sink call that records `vaultLeaderCommission`.
pub const SITE_LEADER: u64 = 0x5596d37;
/// Recording sink call of the create body `0x559ac10` (inner A) that records `vaultCreate`.
pub const SITE_CREATE: u64 = 0x559baf2;

/// `vaultCreate.fee` on the flag-0 side (`movsd xmm0,[0x459380]`, f64 10000.0; `0x559b907`).
pub const VAULT_CREATE_FEE: f64 = 10_000.0;
/// What the flag-0 side charges through slots `0x64e7170` and `0x64e7918` (`rdx = 0x2540be400`).
pub const VAULT_CREATE_CHARGE: u64 = 10_000_000_000;

/// `vaultDeposit`: `usdc` f64 at +0x08, `vault` at +0x10 (`vaults-move-core-115` rule 8).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VaultDeposit {
    pub usdc: f64,
    pub vault: Address,
}

/// `vaultWithdraw`: `requestedUsd` +0x08, `commission` +0x10, `closingCost` +0x18, `basis` +0x20,
/// `netWithdrawnUsd` +0x28, `vault` +0x30, `user` +0x44.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VaultWithdraw {
    pub requested_usd: f64,
    pub commission: f64,
    pub closing_cost: f64,
    pub basis: f64,
    pub net_withdrawn_usd: f64,
    pub vault: Address,
    pub user: Address,
}

/// `vaultLeaderCommission`: `usdc` f64 at +0x08, `user` at +0x10.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VaultLeaderCommission {
    pub usdc: f64,
    pub user: Address,
}

/// `vaultCreate`: `usdc` f64 at +0x08, `fee` f64 at +0x10, `vault` at +0x18.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VaultCreate {
    pub usdc: f64,
    pub fee: f64,
    pub vault: Address,
}

impl VaultCreate {
    /// What the create bodies build from the u64 frame word (`[rsp+0xb8]`, arm `[rsp+0x88]`) and the
    /// flag byte tested before the fee is chosen (`0x559b40e`, `0x559f0fe`, `0x2c3deb3`).
    ///
    /// `usdc` is the word converted to f64 (one rounding, as the `0x451210`/`0x450170` sequence and
    /// `as f64` both do) divided by 1e6 (`0x4599a0`). `fee` is [`VAULT_CREATE_FEE`] when the flag is 0
    /// and 0.0 otherwise. On #115 the flag is 0 on every entry (callers `0x54a45a0`, `0x54a4cb0` and
    /// `0x2bdd3b0` store the constant 0), so only the 10000.0 side is reachable.
    pub fn from_frame(amount: u64, flag: u8, vault: Address) -> Self {
        VaultCreate {
            usdc: amount as f64 / 1e6,
            fee: if flag == 0 { VAULT_CREATE_FEE } else { 0.0 },
            vault,
        }
    }
}

/// An unsigned amount in whole USDC and the vault whose distribution produced it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VaultDistribution {
    pub usdc: f64,
    pub vault: Address,
}

/// LedgerDelta variants recorded by vault transfers, creation and distribution.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LedgerDelta {
    VaultCreate(VaultCreate),
    VaultDeposit(VaultDeposit),
    VaultWithdraw(VaultWithdraw),
    VaultDistribution(VaultDistribution),
    VaultLeaderCommission(VaultLeaderCommission),
}

fn put_f64(buf: &mut [u8; DELTA_LEN], at: usize, value: f64) {
    buf[at..at + 8].copy_from_slice(&value.to_bits().to_le_bytes());
}

fn f64_at(buf: &[u8; DELTA_LEN], at: usize) -> f64 {
    f64::from_bits(u64::from_le_bytes(buf[at..at + 8].try_into().unwrap()))
}

fn address_at(buf: &[u8], at: usize) -> Address {
    buf[at..at + 20].try_into().unwrap()
}

/// First word of an image (the niche head).
pub fn head(buf: &[u8]) -> u64 {
    u64::from_le_bytes(buf[..8].try_into().unwrap())
}

impl LedgerDelta {
    /// Niche word at +0.
    pub fn tag(&self) -> u64 {
        match self {
            LedgerDelta::VaultCreate(_) => VAULT_CREATE_TAG,
            LedgerDelta::VaultDeposit(_) => VAULT_DEPOSIT_TAG,
            LedgerDelta::VaultWithdraw(_) => VAULT_WITHDRAW_TAG,
            LedgerDelta::VaultDistribution(_) => VAULT_DISTRIBUTION_TAG,
            LedgerDelta::VaultLeaderCommission(_) => VAULT_LEADER_COMMISSION_TAG,
        }
    }

    /// End of the bytes this variant writes: everything after it keeps the buffer's contents.
    pub fn written_len(&self) -> usize {
        match self {
            LedgerDelta::VaultWithdraw(_) => 0x58,
            LedgerDelta::VaultCreate(_) => 0x2c,
            _ => 0x24,
        }
    }

    /// Write the head and fields into `buf`, leaving `buf[written_len()..]` unchanged.
    pub fn write_image(&self, buf: &mut [u8; DELTA_LEN]) {
        buf[..8].copy_from_slice(&self.tag().to_le_bytes());
        match *self {
            LedgerDelta::VaultCreate(c) => {
                put_f64(buf, 0x08, c.usdc);
                put_f64(buf, 0x10, c.fee);
                buf[0x18..0x2c].copy_from_slice(&c.vault);
            }
            LedgerDelta::VaultDeposit(d) => {
                put_f64(buf, 0x08, d.usdc);
                buf[0x10..0x24].copy_from_slice(&d.vault);
            }
            LedgerDelta::VaultDistribution(d) => {
                put_f64(buf, 0x08, d.usdc);
                buf[0x10..0x24].copy_from_slice(&d.vault);
            }
            LedgerDelta::VaultWithdraw(w) => {
                put_f64(buf, 0x08, w.requested_usd);
                put_f64(buf, 0x10, w.commission);
                put_f64(buf, 0x18, w.closing_cost);
                put_f64(buf, 0x20, w.basis);
                put_f64(buf, 0x28, w.net_withdrawn_usd);
                buf[0x30..0x44].copy_from_slice(&w.vault);
                buf[0x44..0x58].copy_from_slice(&w.user);
            }
            LedgerDelta::VaultLeaderCommission(l) => {
                put_f64(buf, 0x08, l.usdc);
                buf[0x10..0x24].copy_from_slice(&l.user);
            }
        }
    }

    /// Image over a zeroed buffer. The node's bytes past `written_len()` are not zero (they are the
    /// result buffer's previous contents); use [`write_image`](Self::write_image) to keep them.
    pub fn image(&self) -> [u8; DELTA_LEN] {
        let mut buf = [0; DELTA_LEN];
        self.write_image(&mut buf);
        buf
    }

    /// Read a supported variant back; `None` for any other head.
    pub fn from_image(buf: &[u8; DELTA_LEN]) -> Option<Self> {
        Some(match head(buf) {
            VAULT_CREATE_TAG => LedgerDelta::VaultCreate(VaultCreate {
                usdc: f64_at(buf, 0x08),
                fee: f64_at(buf, 0x10),
                vault: address_at(buf, 0x18),
            }),
            VAULT_DEPOSIT_TAG => LedgerDelta::VaultDeposit(VaultDeposit {
                usdc: f64_at(buf, 0x08),
                vault: address_at(buf, 0x10),
            }),
            VAULT_DISTRIBUTION_TAG => LedgerDelta::VaultDistribution(VaultDistribution {
                usdc: f64_at(buf, 0x08),
                vault: address_at(buf, 0x10),
            }),
            VAULT_WITHDRAW_TAG => LedgerDelta::VaultWithdraw(VaultWithdraw {
                requested_usd: f64_at(buf, 0x08),
                commission: f64_at(buf, 0x10),
                closing_cost: f64_at(buf, 0x18),
                basis: f64_at(buf, 0x20),
                net_withdrawn_usd: f64_at(buf, 0x28),
                vault: address_at(buf, 0x30),
                user: address_at(buf, 0x44),
            }),
            VAULT_LEADER_COMMISSION_TAG => {
                LedgerDelta::VaultLeaderCommission(VaultLeaderCommission {
                    usdc: f64_at(buf, 0x08),
                    user: address_at(buf, 0x10),
                })
            }
            _ => return None,
        })
    }
}

/// One LedgerDelta with the addresses A lists for it (the users vector it passes to the sink).
#[derive(Clone, Debug, PartialEq)]
pub struct LedgerEvent {
    pub users: Vec<Address>,
    pub delta: LedgerDelta,
}

/// Build one recording event from the signed, price-converted micro-USDC delta
/// in r12 at `0x54a5d6e`. The address is the current delta key, including the
/// vault itself for its debit. The sign is absent from the recorded amount.
pub fn distribution_event(user: Address, vault: Address, converted_usdc: i64) -> LedgerEvent {
    LedgerEvent {
        users: vec![user],
        delta: LedgerDelta::VaultDistribution(VaultDistribution {
            usdc: converted_usdc.unsigned_abs() as f64 / 1e6,
            vault,
        }),
    }
}

/// Events A records for a deposit through the move core `0x44ae810` (`r9b = 0`): one
/// `vaultDeposit` with users `[depositor, vault]` when the move is accepted, nothing otherwise.
/// The users are the move core's source address and A's vault lookup key; that the lookup key
/// equals the move core's `vault` field is assumed here, not shown by the packet.
pub fn deposit_events(req: &MoveRequest, outcome: &MoveOutcome) -> Vec<LedgerEvent> {
    match outcome {
        MoveOutcome::Accepted {
            amount_usd, vault, ..
        } => vec![LedgerEvent {
            users: vec![req.depositor, req.vault],
            delta: LedgerDelta::VaultDeposit(VaultDeposit {
                usdc: *amount_usd,
                vault: *vault,
            }),
        }],
        _ => Vec::new(),
    }
}

/// Events A records for a withdrawal through the split body `0x44af2f0`, in call order: the
/// leader's `vaultLeaderCommission` (users `[leader]`, the vault object's `+0xa0` key) when the
/// split credits the leader, then the `vaultWithdraw` (users `[depositor, vault]`). Nothing for
/// an empty or failed split.
pub fn withdraw_events(outcome: &SplitOutcome) -> Vec<LedgerEvent> {
    let SplitOutcome::Settled(r) = outcome else {
        return Vec::new();
    };
    let mut events = Vec::new();
    if let Some(leader) = r.leader_recipient {
        events.push(LedgerEvent {
            users: vec![leader],
            delta: LedgerDelta::VaultLeaderCommission(VaultLeaderCommission {
                usdc: r.leader_commission_usd,
                user: leader,
            }),
        });
    }
    events.push(LedgerEvent {
        users: vec![r.depositor, r.vault],
        delta: LedgerDelta::VaultWithdraw(VaultWithdraw {
            requested_usd: r.limit_usd,
            commission: r.leader_commission_usd,
            closing_cost: r.closing_gap_usd,
            basis: r.basis_units_usd,
            net_withdrawn_usd: r.depositor_keep_usd,
            vault: r.vault,
            user: r.depositor,
        }),
    });
    events
}

/// Events vault creation records. `Vault::new` (`0x44ae320`) copies the move core's `vaultDeposit` to
/// `rsp+0x238` and drops it (`0x44e1250`); the create body then records one `vaultCreate` for
/// `[creator, vault]`. So an accepted initial deposit yields the `vaultCreate` alone. When the move core
/// rejects, `Vault::new` returns Err and no path from that side of the result test reaches the sink
/// call (static CFG in the packet), so nothing is recorded.
///
/// `creator` is the frame key the body lists first (`[rsp+0x210]`, arm `[rsp+0x1e0]`): the body's entry
/// copy of the 20 bytes behind closure +0x68 (A in `RE-001-node115-vault-create-context`). That A is the
/// creator is the packet's inference. `amount` is the frame word converted to `usdc` (`[rsp+0xb8]`, arm
/// `[rsp+0x88]`): the entry copy of the word behind closure +0x78. The outer loads it from action +0x40,
/// the same word `Vault::new` reads at closure +0x40 and hands the move core as the deposit. This comes from
/// the packet's `static.slot_provenance`, `static.vault_new_deposit` and `static.outer_word`, under its stated
/// assumptions.
pub fn create_events(
    creator: Address,
    vault: Address,
    amount: u64,
    flag: u8,
    outcome: &MoveOutcome,
) -> Vec<LedgerEvent> {
    match outcome {
        MoveOutcome::Accepted { .. } => vec![LedgerEvent {
            users: vec![creator, vault],
            delta: LedgerDelta::VaultCreate(VaultCreate::from_frame(amount, flag, vault)),
        }],
        _ => Vec::new(),
    }
}

/// The 32 context bytes A passes to the sink (`0x5595f62..0x5595f8a`, `0x5596cd9..0x5596cfe`):
/// `0x421dc00(out, mode, a = [state+0x28], b = [state+8], c = 0)` when the dword at state `+0` is
/// 1, otherwise 32 zero bytes. `mode` is the byte at state `+0x170a`.
pub fn context_hash(state_tag: u32, mode: u8, word_28: u64, word_08: u64) -> [u8; 32] {
    if state_tag == 1 {
        node115_event_context_id::event_context(mode, word_28, word_08, 0)
    } else {
        [0; 32]
    }
}

/// What one sink call carries; the sink moves it into a row.
#[derive(Clone, Debug, PartialEq)]
pub struct LedgerRow {
    pub users: Vec<Address>,
    pub delta: [u8; DELTA_LEN],
    pub hash: [u8; 32],
    /// Block time copied from state `+0x60`.
    pub time: [u8; 12],
}

impl LedgerRow {
    /// The 0xf4 bytes `0x51fb310` builds: users `Vec` words at +0 (A allocates exactly `len`
    /// keys, so capacity = length), delta at +0x18, hash at +0xc8, block time at +0xe8.
    /// `users_ptr` stands for the address of the keys' allocation.
    pub fn image(&self, users_ptr: u64) -> [u8; ROW_WRITTEN_LEN] {
        let mut out = [0; ROW_WRITTEN_LEN];
        let n = self.users.len() as u64;
        out[0x00..0x08].copy_from_slice(&n.to_le_bytes());
        out[0x08..0x10].copy_from_slice(&users_ptr.to_le_bytes());
        out[0x10..0x18].copy_from_slice(&n.to_le_bytes());
        out[0x18..0xc8].copy_from_slice(&self.delta);
        out[0xc8..0xe8].copy_from_slice(&self.hash);
        out[0xe8..0xf4].copy_from_slice(&self.time);
        out
    }
}

/// One call of the recording sink slot `0x64ebc18` made by A.
#[derive(Clone, Debug, PartialEq)]
pub struct SinkCall {
    pub site: u64,
    pub row: LedgerRow,
}

/// A's deposit tail: the move core's result buffer is forwarded whole (all 0xb0 bytes) unless its
/// head is [`EMPTY_TAG`] (A then ends at `0x5596539`).
pub fn deposit_sink_calls(
    result: &[u8; DELTA_LEN],
    depositor: Address,
    vault_key: Address,
    time: [u8; 12],
    hash: [u8; 32],
) -> Vec<SinkCall> {
    if head(result) == EMPTY_TAG {
        return Vec::new();
    }
    vec![SinkCall {
        site: SITE_SHARED,
        row: LedgerRow {
            users: vec![depositor, vault_key],
            delta: *result,
            hash,
            time,
        },
    }]
}

/// The create body's tail (`0x559b907` or `0x559b989` to the sink call `0x559baf2`): it writes a
/// `vaultCreate` over the first 0x2c bytes of its frame buffer `buf` (the rest keeps the frame's previous
/// contents) and records it for `[creator, vault]`.
pub fn create_sink_calls(
    buf: &[u8; DELTA_LEN],
    creator: Address,
    vault: Address,
    amount: u64,
    flag: u8,
    time: [u8; 12],
    hash: [u8; 32],
) -> Vec<SinkCall> {
    let mut delta = *buf;
    LedgerDelta::VaultCreate(VaultCreate::from_frame(amount, flag, vault)).write_image(&mut delta);
    vec![SinkCall {
        site: SITE_CREATE,
        row: LedgerRow {
            users: vec![creator, vault],
            delta,
            hash,
            time,
        },
    }]
}

/// A's withdrawal tail. Head [`EMPTY_TAG`]: nothing (A ends at `0x5596e22`). Otherwise, when the
/// leader option word is not [`EMPTY_TAG`], A copies that word and the 0xa8 bytes after it into a
/// delta and records it for `[leader]`; then it records `result[..0xb0]` for `[depositor, vault]`.
pub fn withdraw_sink_calls(
    result: &[u8; SPLIT_FRAME_LEN],
    depositor: Address,
    vault_key: Address,
    leader: Address,
    time: [u8; 12],
    hash: [u8; 32],
) -> Vec<SinkCall> {
    if head(result) == EMPTY_TAG {
        return Vec::new();
    }
    let mut calls = Vec::new();
    if head(&result[LEADER_OPTION_AT..]) != EMPTY_TAG {
        calls.push(SinkCall {
            site: SITE_LEADER,
            row: LedgerRow {
                users: vec![leader],
                delta: result[LEADER_OPTION_AT..].try_into().unwrap(),
                hash,
                time,
            },
        });
    }
    calls.push(SinkCall {
        site: SITE_SHARED,
        row: LedgerRow {
            users: vec![depositor, vault_key],
            delta: result[..DELTA_LEN].try_into().unwrap(),
            hash,
            time,
        },
    });
    calls
}

/// Store selected by the word at `rec+0xb0` (receiver `+0x848`).
#[derive(Clone, Debug, PartialEq)]
pub enum RecorderStore {
    /// Non-negative word (the dataful variant, index 1): a `Vec` of rows whose capacity is the word.
    Rows(Vec<LedgerRow>),
    /// `2^63` (index 0): the row and the clock reading go to `0x4e3c5a0`, then the row is dropped.
    Writer,
    /// `2^63 + k`, `k >= 2`.
    Timed { variant: u64 },
}

impl RecorderStore {
    /// Index `0x51ca4e0` dispatches on: `word ^ 2^63` for a negative word, 1 otherwise. A word of
    /// `2^63 + 1` also selects the vector path; the niche never stores it.
    pub fn index_of_word(word: u64) -> u64 {
        if (word as i64) < 0 {
            word ^ NICHE
        } else {
            1
        }
    }
}

/// The recording sink's receiver (state `+0x7c0`).
#[derive(Clone, Debug, PartialEq)]
pub struct LedgerSink {
    /// `None` when the word at receiver `+0x798` is `2^63` (`0x51fb367`: `0 - word` overflows).
    pub recorder: Option<RecorderStore>,
    /// The dword at receiver `+0xb58`, read as offset 8 of the 24-byte copy of `+0xb50`.
    pub timed_length: u32,
}

/// What happened to one sink call.
#[derive(Clone, Debug, PartialEq)]
pub enum RecordOutcome {
    /// No recorder: the users' keys are freed and the delta dropped; the clock is not read.
    Discarded,
    /// Vector mode: the row was appended at this index; the clock reading is not stored.
    Appended(usize),
    /// Mode 0: `0x4e3c5a0(rec, &now, &row)` receives these (not modelled), then the row is dropped.
    Written { now: [u8; 12], row: LedgerRow },
    /// Timed mode with a zero length: the row is dropped after the clock read.
    Dropped { now: [u8; 12] },
    /// Timed mode with a non-zero length: the conversion and writer `0x4e3be20` were not interpreted.
    Unmodelled { now: [u8; 12], row: LedgerRow },
}

impl LedgerSink {
    /// `0x51fb310` with its recorder `0x51ca4e0`. `clock` is slot `0x64e0990`, called at most once here.
    pub fn record(&mut self, row: LedgerRow, clock: impl FnOnce() -> [u8; 12]) -> RecordOutcome {
        let Some(store) = self.recorder.as_mut() else {
            return RecordOutcome::Discarded;
        };
        let now = clock();
        match store {
            RecorderStore::Rows(rows) => {
                rows.push(row);
                RecordOutcome::Appended(rows.len() - 1)
            }
            RecorderStore::Writer => RecordOutcome::Written { now, row },
            RecorderStore::Timed { .. } if self.timed_length == 0 => RecordOutcome::Dropped { now },
            RecorderStore::Timed { .. } => RecordOutcome::Unmodelled { now, row },
        }
    }
}
