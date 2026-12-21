//! Compact projections for the bare line writers at 0x25f4be0, 0x50e6fe0 and 0x50e2f80.
//! Hex, clock and numeric adapters build on the MIT query and bundle probes.
//! Inputs are caller-supplied data. No hashes or signatures are produced here.
use base::records::{put, Liner};
use chrono::NaiveDateTime;
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::hint::black_box;

#[repr(transparent)]
pub struct Digest(pub [u8; 32]);

#[inline(never)]
pub fn serialize_raw<S: Serializer>(out: &mut [u8], value: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if value.is_empty() {
        s.serialize_str("0x")
    } else {
        s.serialize_str(impl_serde::serialize::to_hex_raw(out, value, false))
    }
}
impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0u8; 66], &self.0, s)
    }
}
#[repr(transparent)]
pub struct Address(pub [u8; 20]);
impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0u8; 42], &self.0, s)
    }
}
#[repr(C)]
// The wire order differs from the field order in the frame.
pub struct Quorum {
    pub d: Digest,
    pub height: Height,
}
impl Serialize for Quorum {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut row = s.serialize_struct("Quorum", 2)?;
        row.serialize_field("height", &self.height)?;
        row.serialize_field("d", &self.d)?;
        row.end()
    }
}
#[repr(C)]
pub struct Signed<A> {
    pub signed_actions: Vec<A>,
    pub broadcaster_nonce: Word,
    pub broadcaster: Address,
}
impl<A: Serialize> Serialize for Signed<A> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_struct("Signed", 3)?;
        out.serialize_field("signed_actions", &self.signed_actions)?;
        out.serialize_field("broadcaster", &self.broadcaster)?;
        out.serialize_field("broadcaster_nonce", &self.broadcaster_nonce)?;
        out.end()
    }
}
#[repr(transparent)]
// Arc supplies the observed payload offset. Ownership remains inferred.
pub struct Shared<A>(pub std::sync::Arc<Signed<A>>);
impl<A: Serialize> Serialize for Shared<A> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.as_ref().serialize(s)
    }
}
pub type Bundle<A> = (Digest, Shared<A>);
#[repr(transparent)]
pub struct Bundles<A>(pub Vec<Bundle<A>>);
struct BundleView<'a, A>(&'a [Bundle<A>]);
impl<A: Serialize> Serialize for BundleView<'_, A> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0)
    }
}
impl<A: Serialize> Serialize for Bundles<A> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        BundleView(&self.0).serialize(s)
    }
    #[cfg(projected)]
    #[inline(always)]
    fn append_value<M: serde::ser::SerializeMap + ?Sized>(
        &self,
        map: &mut M,
    ) -> Result<(), M::Error> {
        map.serialize_value(&BundleView(&self.0))
    }
}
#[derive(Serialize)]
pub struct Hardfork {
    pub version: Height,
    pub round: Word,
}
pub struct Time(pub NaiveDateTime);
impl Serialize for Time {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&Iso(&self))
    }
}
#[repr(C)]
// Physical block layout. The clock and proposer have independent JSON adapters.
pub struct Block<A> {
    pub signed_action_bundles: Bundles<A>,
    pub round: Word,
    pub parent_round: Word,
    pub hardfork: Hardfork,
    pub time: Time,
    pub proposer: Address,
}
impl<A: Serialize> Serialize for Block<A> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut block = s.serialize_struct("Block", 6)?;
        block.serialize_field("time", &self.time)?;
        block.serialize_field("signed_action_bundles", &self.signed_action_bundles)?;
        block.serialize_field("round", &self.round)?;
        block.serialize_field("parent_round", &self.parent_round)?;
        fork(&mut block, &self.hardfork)?;
        propose(&mut block, &self.proposer)?;
        block.end()
    }
}
#[repr(C)]
pub struct Responses<T>(pub Digest, pub Vec<T>);
impl<T: Serialize> Serialize for Responses<T> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut out = s.serialize_tuple(2)?;
        out.serialize_element(&self.0)?;
        out.serialize_element(&List(&self.1))?;
        out.end()
    }
}
struct List<'a, T>(&'a [T]);
impl<T: Serialize> Serialize for List<'_, T> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut out = s.serialize_seq(Some(self.0.len()))?;
        for item in self.0 {
            out.serialize_element(item)?;
        }
        out.end()
    }
}
#[repr(u8)]
pub enum Response<T> {
    Full(Vec<Responses<T>>),
    Hash(Digest),
}
impl<T: Serialize> Serialize for Response<T> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(projected)]
        return match self {
            Self::Full(v) => s.response_variant("Response", 0, "Full", v),
            Self::Hash(h) => s.response_variant("Response", 1, "Hash", h),
        };
        #[cfg(not(projected))]
        match self {
            Self::Full(v) => s.serialize_newtype_variant("Response", 0, "Full", v),
            Self::Hash(h) => s.serialize_newtype_variant("Response", 1, "Hash", h),
        }
    }
}
#[repr(C)]
pub struct Replica<A, T> {
    pub abci_block: Block<A>,
    pub resps: Option<Response<T>>,
    pub height: Height,
}
impl<A: Serialize, T: Serialize> Serialize for Replica<A, T> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut row = s.serialize_struct("Replica", 3)?;
        row.serialize_field("abci_block", &self.abci_block)?;
        row.serialize_field("resps", &self.resps)?;
        row.serialize_field("height", &self.height)?;
        row.end()
    }
}
#[derive(Serialize)]
// Declaration order fixes user before res in JSON.
pub struct Outcome {
    pub user: Option<Address>,
    pub res: FSignedActionResult,
}
#[derive(Serialize)]
#[serde(tag = "status", content = "response", rename_all = "camelCase")]
pub enum FSignedActionResult {
    Ok(FActionSuccess),
    Err(ErrorText),
}

#[derive(Serialize)]
#[serde(tag = "type", content = "data", rename_all = "camelCase")]
pub enum FActionSuccess {
    Order(OrderReply),
    Cancel(CancelReply),
    CreateVault(VaultAddress),
    Liquidation(Collection<u64>),
    TwapOrder(TwapOrderReply),
    TwapCancel(TwapCancelReply),
    TrailingStop(TrailingStopReply),
    CreateSubAccount(Address),
    Token(TokenIndex),
    Spot(Word),
    ValidatorVote(Vote),
    GovernanceProposal(Digest),
    SetGlobal(Collection<String>),
    Delayed(DelayedReply),
    Default,
}
#[derive(Serialize)]
pub struct OrderReply {
    pub statuses: Collection<OrderStatus>,
}
#[derive(Serialize)]
pub struct CancelReply {
    pub statuses: Collection<CancelStatus>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CancelStatus {
    Success,
    Error(String),
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
// The two visible order status payloads carry optional 16-byte client IDs.
// Quantity tests are limited to the selected finite values below.
pub enum OrderStatus {
    Filled {
        #[serde(rename = "totalSz")]
        total: Amount,
        #[serde(rename = "avgPx")]
        price: Amount,
        oid: Height,
        #[serde(skip_serializing_if = "Option::is_none")]
        cloid: Option<Client>,
    },
    Resting {
        oid: Height,
        #[serde(skip_serializing_if = "Option::is_none")]
        cloid: Option<Client>,
    },
    WaitingForFill,
    WaitingForTrigger,
    Error(String),
}
#[derive(Serialize)]
pub struct TwapOrderReply {
    pub status: Twap,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Twap {
    Running {
        #[serde(rename = "twapId")]
        id: Height,
    },
    Error(String),
}
#[derive(Serialize)]
pub struct TwapCancelReply {
    pub status: CancelStatus,
}
#[derive(Serialize)]
pub struct TrailingStopReply {
    pub oid: Height,
}
#[derive(Serialize)]
pub struct DelayId {
    pub height: Height,
    pub tx_index: Height,
}
#[derive(Serialize)]
pub struct DelayedReply {
    #[serde(rename = "delayedUntil")]
    pub delayed_until: Height,
    pub id: DelayId,
}
#[inline(never)]
pub fn quorum(l: &mut Liner, t: &NaiveDateTime, record: &Quorum) {
    put(l, t, record)
}
#[inline(never)]
pub fn replica(l: &mut Liner, t: &NaiveDateTime, record: &Replica<String, Outcome>) {
    put(l, t, record)
}
#[inline(never)]
pub fn decimal(x: u64, b: &mut itoa::Buffer) -> &str {
    b.format(x)
}
#[inline(never)]
pub fn buffer(n: usize) -> Vec<u8> {
    Vec::with_capacity(n)
}
pub fn retain() {
    black_box(quorum as *const ());
    black_box(replica as *const ());
    black_box(decimal as *const ());
    black_box(buffer as *const ());
}
#[inline(never)]
fn fork<S: SerializeStruct>(out: &mut S, x: &Hardfork) -> Result<(), S::Error> {
    out.serialize_field("hardfork", x)
}
#[inline(never)]
fn propose<S: SerializeStruct>(out: &mut S, x: &Address) -> Result<(), S::Error> {
    out.serialize_field("proposer", x)
}

#[repr(transparent)]
pub struct Height(pub u64);
impl Serialize for Height {
    #[cfg(projected)]
    #[inline(always)]
    fn append_value<M: serde::ser::SerializeMap + ?Sized>(
        &self,
        map: &mut M,
    ) -> Result<(), M::Error> {
        let n = self.0;
        map.serialize_value(&n)
    }
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0)
    }
}
#[repr(transparent)]
pub struct Word(pub u64);
impl Serialize for Word {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Word", &self.0)
    }
}
struct Iso<'a>(&'a &'a Time);
impl std::fmt::Display for Iso<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.0 .0, f)
    }
}

#[repr(transparent)]
// Different source types select separate arms even where the underlying
// value writer is shared (token and spot, vault and subaccount).
pub struct TokenIndex(pub Word);
impl Serialize for TokenIndex {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

#[repr(transparent)]
pub struct VaultAddress(pub Address);
impl Serialize for VaultAddress {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

#[repr(transparent)]
pub struct ErrorText(pub String);
impl Serialize for ErrorText {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
    #[cfg(projected)]
    #[inline(always)]
    fn append_value<M: serde::ser::SerializeMap + ?Sized>(
        &self,
        map: &mut M,
    ) -> Result<(), M::Error> {
        map.serialize_value(self.0.as_str())
    }
}

#[repr(transparent)]
pub struct Collection<T>(pub Vec<T>);
impl<T: Serialize> Serialize for Collection<T> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.as_slice())
    }
    #[cfg(projected)]
    #[inline(always)]
    fn append_value<M: serde::ser::SerializeMap + ?Sized>(
        &self,
        map: &mut M,
    ) -> Result<(), M::Error> {
        let list = self.0.as_slice();
        map.serialize_value(list)
    }
}

#[repr(transparent)]
#[derive(Clone, Copy)]
// Copy the one-byte aggregate before emitting its scalar. This follows
// the flag writer at RE-012-i3911-gossip-flag-writers.
pub struct Vote([bool; 1]);
impl From<bool> for Vote {
    fn from(v: bool) -> Self {
        Self([v])
    }
}
impl Serialize for Vote {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bool(self.0[0])
    }
    #[cfg(projected)]
    #[inline(always)]
    fn append_value<M: serde::ser::SerializeMap + ?Sized>(
        &self,
        map: &mut M,
    ) -> Result<(), M::Error> {
        let v = *self;
        map.serialize_value(&v)
    }
}

// Finite fixture amounts follow action-dispatch/src/reply.rs.
#[repr(transparent)]
pub struct Amount(pub f64);
impl Serialize for Amount {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = format!("{:.10}", self.0);
        while text.ends_with('0') && !text.ends_with(".0") {
            text.pop();
        }
        s.serialize_str(if text == "-0.0" { "0.0" } else { &text })
    }
}
#[repr(transparent)]
pub struct Client(pub [u8; 16]);
impl Serialize for Client {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0u8; 34], &self.0, s)
    }
}
