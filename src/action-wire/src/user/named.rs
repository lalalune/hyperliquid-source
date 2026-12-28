//! Read named signing bodies and typed user arrays emitted by #115.
//! This does not validate execution payloads or reinterpret arbitrary MessagePack
//! as canonical wire data. The ordinary Agent route preserves the original bytes.
use super::{
    AbstractionKind, AddressEncoding, Aqav2Role, BorrowLendOperation, ChainSelector, ContainerMode,
    DataMode, L1Action, MultiSigEnvelope, MultiSigPayload, ProposalCategory, UserAction,
    UserSignedAction, UserSigningError, VoteChoice,
};
use crate::enum_variant_matchers::{ActionVariantSet, SHORT114_WIRE_NAMES, TAG18_WIRE_NAMES};
use crate::variants::{variant_by_wire_name, ActionVariantInfo};
use crate::{eip712, recover, rmp_signable, ActionContext, Address};

use super::{
    nested::{global::GlobalVote, NestedAction},
    orders::{OrderAction, OrderKey},
};

mod multi_sig;
pub use multi_sig::{MultiSigAccount, MultiSigError, MultiSigState};

#[derive(Clone, Copy, Debug)]
enum Body<'a> {
    User(UserSignedAction<'a>),
    Agent,
    VoteGlobal(VoteGlobalSelector),
    L1(L1Action<'a>),
    MultiSig {
        chain_id_be: [u8; 32],
        after_type: &'a [u8],
        payload: MultiSigPayload,
        signatures: &'a [u8],
        count: usize,
        inner: &'a [u8],
    },
}

/// Selector pair from the VoteGlobal serializer. The wire names come from
/// the same tables as the independent #115 enum visitors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteGlobalSelector {
    index: u8,
    child: Option<u8>,
}

impl VoteGlobalSelector {
    /// 0x28ebdf0 reuses the Action word. DD reuses it again at 0x28e3f50.
    /// Word 97 would ask the 18-entry child table for entry 95.
    pub fn from_native_word(word: u64) -> Option<Self> {
        let index = match word {
            0..=19 => 77,
            20..=133 => (word - 20) as u8,
            _ => return None,
        };
        let child = if index == 77 {
            Some(match word {
                0 | 1 => 1,
                2..=19 => (word - 2) as u8,
                _ => return None,
            })
        } else {
            None
        };
        Some(Self { index, child })
    }

    pub const fn index(self) -> u8 {
        self.index
    }

    pub const fn child(self) -> Option<u8> {
        self.child
    }

    pub fn names(self) -> (&'static str, Option<&'static str>) {
        (
            SHORT114_WIRE_NAMES[self.index as usize],
            self.child.map(|v| TAG18_WIRE_NAMES[v as usize]),
        )
    }

    pub(super) fn parse(r: &mut Reader<'_>) -> Option<Self> {
        let name = r.string()?;
        let index = ActionVariantSet::Short114.from_bytes(name.as_bytes())?;
        let child = if index == 77 {
            r.expect(0x81)?;
            let nested = r.string()?;
            Some(ActionVariantSet::Tag18.from_bytes(nested.as_bytes())?)
        } else {
            None
        };
        Some(Self { index, child })
    }
}

/// A named signing body. Every action index has a schema. Nested multisig
/// admission is checked separately from MessagePack framing.
#[derive(Clone, Copy, Debug)]
pub struct NamedAction<'a> {
    bytes: &'a [u8],
    variant: &'static ActionVariantInfo,
    body: Body<'a>,
}

impl<'a> NamedAction<'a> {
    /// Read exactly one #115 named signing body, with the type field first.
    /// Returns None for unsupported representations or incomplete input.
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let mut r = Reader::named(bytes);
        let (variant, fields) = r.header()?;
        let body = match variant.index {
            idx if super::is_user_signed(idx) => Body::User(r.user(idx, bytes)?),
            idx if L1Action::supports(idx) => Body::L1(L1Action::read(idx, &mut r, bytes)?),
            idx if NestedAction::supports(idx) => {
                NestedAction::read(idx, &mut r, bytes, false)?;
                Body::Agent
            }
            idx if OrderAction::supports(idx) => {
                OrderAction::read(idx, &mut r, bytes)?;
                Body::Agent
            }
            8 => {
                r.evm(bytes)?;
                Body::Agent
            }
            20 => {
                if fields != 1 {
                    return None;
                }
                let selector = VoteGlobalSelector::parse(&mut r)?;
                let vote = GlobalVote::read_payload(&mut r, selector)?;
                if vote.encode(ContainerMode::Map).ok()? != bytes {
                    return None;
                }
                Body::VoteGlobal(selector)
            }
            52 => {
                if fields != 3 {
                    return None;
                }
                let mut signatures = Vec::new();
                let body = r.multi_sig(Some(&mut signatures))?;
                let Body::MultiSig {
                    mut chain_id_be,
                    payload,
                    inner,
                    ..
                } = body
                else {
                    return None;
                };
                chain_id_be.reverse();
                let canonical = MultiSigEnvelope {
                    signature_chain_id_le: chain_id_be,
                    signatures: &signatures,
                    payload,
                    msgpack_action: inner,
                }
                .encode()
                .ok()?;
                if canonical != bytes {
                    return None;
                }
                // External tags can leave compact arrays inside an outer map.
                // Never use one of those representations for a signing digest.
                // Nested MultiSig is rejected separately by the admission check.
                if framed_variant(inner, ContainerMode::Map)?.index != 52 {
                    NamedAction::parse(inner)?;
                }
                body
            }
            _ => return None,
        };
        r.input.is_empty().then_some(Self {
            bytes,
            variant,
            body,
        })
    }

    pub fn variant(&self) -> &'static ActionVariantInfo {
        self.variant
    }

    pub fn vote_global(&self) -> Option<VoteGlobalSelector> {
        match self.body {
            Body::VoteGlobal(selector) => Some(selector),
            _ => None,
        }
    }

    pub fn l1_action(&self) -> Option<L1Action<'a>> {
        match self.body {
            Body::L1(value) => Some(value),
            _ => None,
        }
    }

    pub fn user_signed(&self) -> Option<UserSignedAction<'a>> {
        match self.body {
            Body::User(value) => Some(value),
            _ => None,
        }
    }

    /// Apply the #115 route and guards before returning the digest that
    /// reaches recovery. The two payload addresses are in their signed order.
    pub fn signing_digest(
        &self,
        context: &ActionContext,
        payload: Option<MultiSigPayload>,
    ) -> Result<[u8; 32], UserSigningError> {
        match (self.body, payload) {
            (Body::User(user), _) => {
                user.check_context(context)?;
                return Ok(user.signing_digest(payload));
            }
            (Body::L1(L1Action::AgentSendAsset { nonce, .. }), None) if nonce != context.nonce => {
                return Err(UserSigningError::NonceMismatch)
            }
            (
                Body::MultiSig {
                    chain_id_be,
                    after_type,
                    ..
                },
                None,
            ) => {
                // The outer hash uses a three-field map. Strip the Action tag only here.
                let mut map = Vec::with_capacity(after_type.len() + 1);
                map.push(0x83);
                map.extend_from_slice(after_type);
                let hash = rmp_signable::connection_id(
                    &map,
                    context.nonce,
                    context.vault_address,
                    context.expires_after,
                );
                return Ok(eip712::send_multi_sig_digest(
                    chain_id_be,
                    context.chain,
                    hash,
                    context.nonce,
                ));
            }
            _ => {}
        }
        let wrapped = payload.map(|p| p.encode_l1(self.bytes));
        Ok(rmp_signable::signing_digest(
            context.chain,
            wrapped.as_deref().unwrap_or(self.bytes),
            context.nonce,
            context.vault_address,
            context.expires_after,
        ))
    }

    pub fn recover_signer<C: recover::Secp256k1>(
        &self,
        context: &ActionContext,
        curve: &C,
        signature: &[u8; 65],
        payload: Option<MultiSigPayload>,
    ) -> Result<Address, UserSigningError> {
        let digest = self.signing_digest(context, payload)?;
        recover::recover_address(curve, signature, &digest).map_err(UserSigningError::Recovery)
    }
}

impl<'a> UserSignedAction<'a> {
    /// Read an exact typed MessagePack body from either #115 struct mode.
    /// EVM data is borrowed directly from a MessagePack binary value.
    pub fn decode_binary(bytes: &'a [u8]) -> Option<Self> {
        Self::decode(bytes, None)
    }

    /// Read a human-readable typed MessagePack body. For SendToEvmWithData,
    /// supply space for the decoded bytes, which the returned action borrows.
    /// Scratch contents are unspecified on error. Other variants use no space.
    pub fn decode_hex(bytes: &'a [u8], scratch: &'a mut [u8]) -> Option<Self> {
        Self::decode(bytes, Some(scratch))
    }

    fn decode(bytes: &'a [u8], scratch: Option<&'a mut [u8]>) -> Option<Self> {
        let mut r = Reader::body(bytes, scratch);
        let (variant, _) = r.header()?;
        r.user(variant.index, bytes)
    }
}

impl<'a> super::EvmRawTx<'a> {
    /// Borrow the bytes from one array or map emitted in binary mode.
    pub fn decode_binary(bytes: &'a [u8]) -> Option<Self> {
        Self::decode(bytes, None)
    }

    /// Decode the human-readable data field into caller-supplied space.
    pub fn decode_hex(bytes: &'a [u8], scratch: &'a mut [u8]) -> Option<Self> {
        Self::decode(bytes, Some(scratch))
    }

    fn decode(bytes: &'a [u8], scratch: Option<&'a mut [u8]>) -> Option<Self> {
        let mut r = Reader::body(bytes, scratch);
        if r.header()?.0.index != 8 {
            return None;
        }
        r.evm(bytes)
    }
}

pub(super) struct Reader<'a> {
    input: &'a [u8],
    pub(super) mode: ContainerMode,
    hex_data: Option<&'a mut [u8]>,
    // Only the vote body reader accepts maps for vectors of pairs.
    pub(super) vote_maps: bool,
    // Only standalone order decoding opts in. Positions count from the end of input.
    pub(super) order_aliases: Option<Vec<(usize, OrderKey)>>,
}

impl<'a> Reader<'a> {
    fn named(input: &'a [u8]) -> Self {
        Self {
            input,
            mode: ContainerMode::Map,
            hex_data: None,
            vote_maps: false,
            order_aliases: None,
        }
    }

    pub(super) fn remaining(&self) -> &'a [u8] {
        self.input
    }

    pub(super) fn done(&self) -> bool {
        self.input.is_empty()
    }

    pub(super) fn body(input: &'a [u8], hex_data: Option<&'a mut [u8]>) -> Self {
        let mode = if matches!(input.first(), Some(0x91..=0x9f)) {
            ContainerMode::Array
        } else {
            ContainerMode::Map
        };
        Self {
            input,
            mode,
            hex_data,
            vote_maps: false,
            order_aliases: None,
        }
    }

    fn data_mode(&self) -> DataMode {
        if self.hex_data.is_some() {
            DataMode::Hex
        } else {
            DataMode::Binary
        }
    }

    fn evm(&mut self, bytes: &[u8]) -> Option<super::EvmRawTx<'a>> {
        let mode = self.data_mode();
        let evm = super::EvmRawTx {
            data: self.field("data")?,
        };
        (self.input.is_empty() && evm.encode(self.mode, mode).ok()? == bytes).then_some(evm)
    }

    fn user(&mut self, index: usize, bytes: &[u8]) -> Option<UserSignedAction<'a>> {
        let data = self.data_mode();
        self.key("signatureChainId")?;
        let mut id = self.u256()?;
        id.reverse();
        let user = UserSignedAction {
            signature_chain_id_le: id,
            chain: self.field("hyperliquidChain")?,
            action: UserAction::decode_fields(index, self)?,
        };
        // Enforce the declared count, minimal widths, field order and end of input.
        (self.input.is_empty() && user.encode(self.mode, data).ok()? == bytes).then_some(user)
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.input.split_at_checked(n)?;
        self.input = tail;
        Some(head)
    }

    pub(super) fn peek(&self) -> Option<u8> {
        self.input.first().copied()
    }

    pub(super) fn structure(&mut self) -> Option<u8> {
        match (self.mode, self.next()?) {
            (ContainerMode::Map, m @ 0x80..=0x8f) | (ContainerMode::Array, m @ 0x90..=0x9f) => {
                Some(m & 15)
            }
            _ => None,
        }
    }

    fn next(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    pub(super) fn expect(&mut self, byte: u8) -> Option<()> {
        (self.next()? == byte).then_some(())
    }

    fn number(&mut self, width: usize) -> Option<u64> {
        let mut b = [0; 8];
        b[8 - width..].copy_from_slice(self.take(width)?);
        Some(u64::from_be_bytes(b))
    }

    fn uint(&mut self) -> Option<u64> {
        match self.next()? {
            n @ 0..=127 => Some(n.into()),
            m @ 0xcc..=0xcf => self.number(1 << (m - 0xcc)),
            _ => None,
        }
    }

    pub(super) fn signature(&mut self) -> Option<[u8; 65]> {
        self.expect(if self.mode == ContainerMode::Map {
            0x83
        } else {
            0x93
        })?;
        self.key("r")?;
        let mut r = self.u256()?;
        self.key("s")?;
        let mut s = self.u256()?;
        self.key("v")?;
        let mut signature = [0; 65];
        r.reverse();
        s.reverse();
        signature[..32].copy_from_slice(&r);
        signature[32..64].copy_from_slice(&s);
        signature[64] = u8::try_from(self.uint()?).ok()?;
        Some(signature)
    }

    pub(super) fn vote_map_len(&mut self) -> Option<usize> {
        match self.next()? {
            m @ 0x80..=0x8f => Some((m & 15) as usize),
            0xde => Some(self.number(2)? as usize),
            0xdf => Some(self.number(4)? as usize),
            _ => None,
        }
    }

    pub(super) fn array_len(&mut self) -> Option<usize> {
        match self.next()? {
            m @ 0x90..=0x9f => Some((m & 15) as usize),
            0xdc => Some(self.number(2)? as usize),
            0xdd => Some(self.number(4)? as usize),
            _ => None,
        }
    }

    fn string(&mut self) -> Option<&'a str> {
        let n = match self.next()? {
            m @ 0xa0..=0xbf => (m & 31) as usize,
            m @ 0xd9..=0xdb => self.number(1 << (m - 0xd9))? as usize,
            _ => return None,
        };
        std::str::from_utf8(self.take(n)?).ok()
    }

    pub(super) fn key(&mut self, key: &str) -> Option<()> {
        (self.mode == ContainerMode::Array || self.string()? == key).then_some(())
    }

    pub(super) fn header(&mut self) -> Option<(&'static ActionVariantInfo, usize)> {
        let n = self.structure()?.checked_sub(1)? as usize;
        self.key("type")?;
        Some((variant_by_wire_name(self.string()?)?, n))
    }

    pub(super) fn order_field<T: Decode<'a>>(&mut self, key: OrderKey) -> Option<T> {
        if self.mode == ContainerMode::Map {
            let (short, long) = key.spellings();
            if let Some(rest) = self.input.strip_prefix(long) {
                self.order_aliases.as_mut()?.push((self.input.len(), key));
                self.input = rest;
            } else {
                self.input = self.input.strip_prefix(short)?;
            }
        }
        T::read(self)
    }

    pub(super) fn field<T: Decode<'a>>(&mut self, key: &str) -> Option<T> {
        self.key(key)?;
        T::read(self)
    }

    fn u256(&mut self) -> Option<[u8; 32]> {
        let digits = self.string()?.strip_prefix("0x")?.as_bytes();
        if digits.is_empty() || digits.len() > 64 || (digits.len() > 1 && digits[0] == b'0') {
            return None;
        }
        hex(digits)
    }

    fn skip_fields(&mut self, n: usize) -> Option<()> {
        for _ in 0..n {
            if self.string()? == "type" {
                return None;
            }
            self.skip(64)?;
        }
        Some(())
    }

    // Only count values after checking unsigned length prefixes. No storage
    // proportional to an untrusted container length is allocated.
    fn skip(&mut self, depth: usize) -> Option<()> {
        let m = *self.input.first()?;
        if matches!(m,0xa0..=0xbf|0xd9..=0xdb) {
            self.string()?;
            return Some(());
        }
        self.next()?;
        let count = match m {
            0..=127 | 0xc0 | 0xc2 | 0xc3 | 0xe0..=0xff => 0,
            0x80..=0x8f => 2 * (m & 15) as usize,
            0x90..=0x9f => (m & 15) as usize,
            0xdc | 0xdd => self.number(2 << (m - 0xdc))? as usize,
            0xde | 0xdf => 2 * self.number(2 << (m - 0xde))? as usize,
            _ => {
                let n = match m {
                    0xc4..=0xc6 => self.number(1 << (m - 0xc4))? as usize,
                    0xca => 4,
                    0xcb => 8,
                    0xcc..=0xd3 => 1 << (m & 3),
                    _ => return None,
                };
                self.take(n)?;
                return Some(());
            }
        };
        if count > self.input.len() {
            return None;
        }
        for _ in 0..count {
            self.skip(depth.checked_sub(1)?)?;
        }
        Some(())
    }
}

pub(super) fn hex<const N: usize>(digits: &[u8]) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    for (i, &ch) in digits.iter().rev().enumerate() {
        let nibble = match ch {
            b'0'..=b'9' => ch - b'0',
            b'a'..=b'f' => ch - b'a' + 10,
            _ => return None,
        };
        bytes[N - 1 - i / 2] |= nibble << (4 * (i % 2));
    }
    Some(bytes)
}

pub(super) trait Decode<'a>: Sized {
    // Only pairs can be read without their array header in a keyed map.
    const PAIR: bool = false;
    fn map_entry(_: &mut Reader<'a>) -> Option<Self> {
        None
    }

    fn read(r: &mut Reader<'a>) -> Option<Self>;
}
impl<'a> Decode<'a> for &'a str {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        r.string()
    }
}
impl<'a, T: Decode<'a>> Decode<'a> for Option<T> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        if r.input.first() == Some(&0xc0) {
            r.next()?;
            Some(None)
        } else {
            Some(Some(T::read(r)?))
        }
    }
}
impl<'a> Decode<'a> for &'a [u8] {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        if let Some(scratch) = r.hex_data.take() {
            let digits = r.string()?.strip_prefix("0x")?.as_bytes();
            if digits.len() % 2 != 0 {
                return None;
            }
            let bytes = scratch.get_mut(..digits.len() / 2)?;
            for (out, pair) in bytes.iter_mut().zip(digits.chunks_exact(2)) {
                *out = hex::<1>(pair)?[0];
            }
            return Some(bytes);
        }
        let marker = r.next()?;
        if !(0xc4..=0xc6).contains(&marker) {
            return None;
        }
        let len = r.number(1 << (marker - 0xc4))? as usize;
        r.take(len)
    }
}
impl<const N: usize> Decode<'_> for [u8; N] {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        let digits = r.string()?.strip_prefix("0x")?.as_bytes();
        if digits.len() != 2 * N {
            return None;
        }
        hex(digits)
    }
}
impl Decode<'_> for u64 {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        r.uint()
    }
}
impl Decode<'_> for u32 {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        u32::try_from(r.uint()?).ok()
    }
}
impl Decode<'_> for i64 {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        let marker = *r.input.first()?;
        match marker {
            0xe0..=0xff => Some(r.next()? as i8 as i64),
            0xd0..=0xd3 => {
                r.next()?;
                let width = 1 << (marker - 0xd0);
                let shift = 64 - 8 * width;
                Some(((r.number(width)? << shift) as i64) >> shift)
            }
            _ => i64::try_from(r.uint()?).ok(),
        }
    }
}
impl Decode<'_> for bool {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        match r.next()? {
            0xc2 => Some(false),
            0xc3 => Some(true),
            _ => None,
        }
    }
}

macro_rules! labels {
    ($ty:ident { $($label:literal => $var:ident),+ $(,)? }) => {
        impl Decode<'_> for $ty {
            fn read(r:&mut Reader<'_>)->Option<Self>{
                match r.string()? { $($label=>Some(Self::$var),)+ _=>None }
            }
        }
    }
}

labels!(BorrowLendOperation {"borrow"=>Borrow,"supply"=>Supply,"repay"=>Repay,"withdraw"=>Withdraw});
labels!(Aqav2Role {"technical"=>Technical,"treasury"=>Treasury});
labels!(ChainSelector {"Local"=>Local,"Sandbox"=>Sandbox,"Testnet"=>Testnet,"Mainnet"=>Mainnet});
labels!(ProposalCategory {"accelerated"=>Accelerated,"constitutional"=>Constitutional,"ecosystem"=>Ecosystem,"electoral"=>Electoral});
labels!(VoteChoice {"yes"=>Yes,"no"=>No,"abstain"=>Abstain});
labels!(AddressEncoding {"hex"=>Hex,"base58"=>Base58});
labels!(AbstractionKind {"e"=>Default,"i"=>Disabled,"z"=>DexAbstraction,"u"=>UnifiedAccount,"p"=>PortfolioMargin});

impl<'a> Reader<'a> {
    fn multi_sig(&mut self, mut output: Option<&mut Vec<[u8; 65]>>) -> Option<Body<'a>> {
        let after_type = self.input;
        self.key("signatureChainId")?;
        let chain_id_be = self.u256()?;
        self.key("signatures")?;
        let count = self.array_len()?;
        let raw = self.input;
        for _ in 0..count {
            let signature = self.signature()?;
            if let Some(values) = output.as_mut() {
                values.push(signature);
            }
        }
        let signatures = &raw[..raw.len() - self.input.len()];
        self.key("payload")?;
        if self.structure()? != 3 {
            return None;
        }
        let payload = MultiSigPayload {
            payload_multi_sig_user: self.field("multiSigUser")?,
            outer_signer: self.field("outerSigner")?,
        };
        self.key("action")?;
        let (inner, _) = self.embedded_action()?;
        Some(Body::MultiSig {
            chain_id_be,
            after_type,
            payload,
            signatures,
            count,
            inner,
        })
    }

    // Unit and externally tagged payloads can still be maps inside an array.
    fn embedded_action(&mut self) -> Option<(&'a [u8], &'static ActionVariantInfo)> {
        let mut inner = Self::named(self.input);
        if self.mode == ContainerMode::Array && matches!(self.input.first(), Some(0x91..=0x9f)) {
            inner.mode = ContainerMode::Array;
        }
        let (variant, fields) = inner.header()?;
        if inner.mode == ContainerMode::Map {
            inner.skip_fields(fields)?;
        } else {
            for _ in 0..fields {
                inner.skip(64)?;
            }
        }
        let action = self.take(self.input.len() - inner.input.len())?;
        Some((action, variant))
    }
}

fn framed_variant(action: &[u8], mode: ContainerMode) -> Option<&'static ActionVariantInfo> {
    let mut r = Reader::named(action);
    r.mode = mode;
    let (_, variant) = r.embedded_action()?;
    r.input.is_empty().then_some(variant)
}

impl<'a> rmp_signable::DelayedActionRecord<'a> {
    /// Resolve one framed action without applying its execution rules.
    pub fn action_variant(&self, mode: ContainerMode) -> Option<&'static ActionVariantInfo> {
        framed_variant(self.action, mode)
    }

    /// Read an emitted #115 delayed action. Preserve the nested action as a
    /// borrowed slice. The outer fields and id must match the writer exactly.
    pub fn decode(bytes: &'a [u8], data_mode: DataMode) -> Option<Self> {
        use rmp_signable::{Broadcaster, DelayedActionId};
        let mut r = Reader::named(bytes);
        let id_marker = match r.next()? {
            0x86 => 0x82,
            0x96 => {
                r.mode = ContainerMode::Array;
                0x92
            }
            _ => return None,
        };
        let user = r.field("user")?;
        r.key("action")?;
        let (action, _) = r.embedded_action()?;
        r.key("id")?;
        r.expect(id_marker)?;
        let id = DelayedActionId {
            height: r.field("height")?,
            tx_index: r.field("tx_index")?,
        };
        let is_frontend = r.field("is_frontend")?;
        r.key("expires_after")?;
        let expires_after = if r.input.first() == Some(&0xc0) {
            r.next()?;
            None
        } else {
            Some(r.uint()?)
        };
        r.key("broadcaster")?;
        r.expect(0x81)?;
        let broadcaster = match (r.string()?, data_mode) {
            ("Broadcaster", _) => Broadcaster::Broadcaster(Decode::read(&mut r)?),
            ("Evm", DataMode::Hex) => Broadcaster::Evm(Decode::read(&mut r)?),
            ("Evm", DataMode::Binary) => {
                r.expect(0xc4)?;
                r.expect(32)?;
                Broadcaster::Evm(r.take(32)?.try_into().ok()?)
            }
            _ => return None,
        };
        let value = Self {
            user,
            action,
            id,
            is_frontend,
            expires_after,
            broadcaster,
        };
        (r.input.is_empty() && value.encode(r.mode, data_mode)? == bytes).then_some(value)
    }
}

impl<'a> Reader<'a> {
    fn signed(&mut self) -> Option<super::SignedAction<'a>> {
        let start = self.input;
        let marker = self.next()?;
        self.mode = match marker {
            0x83..=0x86 => ContainerMode::Map,
            0x93..=0x96 => ContainerMode::Array,
            _ => return None,
        };
        self.key("signature")?;
        let signature = self.signature()?;
        // In array mode the optional address starts with a string, while
        // every Action starts with a map or an array. In map mode peek at
        // the key. Likewise the frontend marker always precedes a uint.
        let has_vault = match self.mode {
            ContainerMode::Map => Reader::named(self.input).string()? == "vaultAddress",
            ContainerMode::Array => self.input.first() == Some(&0xd9),
        };
        let vault_address = if has_vault {
            Some(self.field("vaultAddress")?)
        } else {
            None
        };
        self.key("action")?;
        let (action, _) = self.embedded_action()?;
        let is_frontend = match self.mode {
            ContainerMode::Map => Reader::named(self.input).string()? == "isFrontend",
            ContainerMode::Array => self.input.first() == Some(&0xc3),
        };
        if is_frontend {
            self.key("isFrontend")?;
            self.expect(0xc3)?;
        }
        let nonce = self.field("nonce")?;
        let used = 3 + u8::from(has_vault) + u8::from(is_frontend);
        let expires_after = match (marker & 15).checked_sub(used)? {
            0 => None,
            1 => Some(self.field("expiresAfter")?),
            _ => return None,
        };
        let value = super::SignedAction {
            signature,
            vault_address,
            action,
            is_frontend,
            nonce,
            expires_after,
        };
        let wire = &start[..start.len() - self.input.len()];
        (value.encode(self.mode)? == wire).then_some(value)
    }
}

/// A complete wrapper as emitted on the wire. The enclosed action may still
/// be compact or use hex EVM data. Use signing_body before outer recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedMultiSig<'a> {
    pub signature_chain_id_le: [u8; 32],
    pub signatures: Vec<[u8; 65]>,
    pub payload: MultiSigPayload,
    pub action: &'a [u8],
}

impl<'a> DecodedMultiSig<'a> {
    /// Read one map or array. Signature count and child eligibility are
    /// separate admission checks in NamedAction::verify_multi_sig.
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut r = Reader::body(bytes, None);
        let (variant, fields) = r.header()?;
        if variant.index != 52 || fields != 3 {
            return None;
        }
        let mut signatures = Vec::new();
        let Body::MultiSig {
            mut chain_id_be,
            payload,
            inner,
            ..
        } = r.multi_sig(Some(&mut signatures))?
        else {
            return None;
        };
        chain_id_be.reverse();
        let value = Self {
            signature_chain_id_le: chain_id_be,
            signatures,
            payload,
            action: inner,
        };
        (r.done() && value.encode(r.mode)? == bytes).then_some(value)
    }

    pub(super) fn wrapper<'b>(&'b self, child: &'b [u8]) -> MultiSigEnvelope<'b> {
        MultiSigEnvelope {
            signature_chain_id_le: self.signature_chain_id_le,
            signatures: &self.signatures,
            payload: self.payload,
            msgpack_action: child,
        }
    }

    /// Preserve the original child, which must already use the requested mode.
    pub fn encode(&self, mode: ContainerMode) -> Option<Vec<u8>> {
        framed_variant(self.action, mode)?;
        self.wrapper(self.action).write(true, mode).ok()
    }

    /// Convert a supported child to a named binary map before embedding it.
    /// Nested multisig cannot pass the native payload admission check.
    pub fn signing_body(&self, data: DataMode, scratch: &mut [u8]) -> Option<Vec<u8>> {
        let child = signing_map(self.action, data, scratch, false)?;
        self.wrapper(&child).encode().ok()
    }
}

fn signing_map(
    bytes: &[u8],
    data: DataMode,
    scratch: &mut [u8],
    allow_multi: bool,
) -> Option<Vec<u8>> {
    rewrite(bytes, ContainerMode::Map, data, scratch, allow_multi)
}

/// Read a supported body in either container mode and write it in `mode`, with
/// binary data. A MultiSig is only written as a map.
pub(super) fn rewrite(
    bytes: &[u8],
    mode: ContainerMode,
    data: DataMode,
    scratch: &mut [u8],
    allow_multi: bool,
) -> Option<Vec<u8>> {
    let mut r = Reader::body(bytes, (data == DataMode::Hex).then_some(scratch));
    let (variant, _) = r.header()?;
    match variant.index {
        20 => GlobalVote::decode(bytes)?.encode(mode).ok(),
        52 if allow_multi && mode == ContainerMode::Map => {
            DecodedMultiSig::decode(bytes)?.signing_body(data, scratch)
        }
        8 => r.evm(bytes)?.encode(mode, DataMode::Binary).ok(),
        i if super::is_user_signed(i) => r.user(i, bytes)?.encode(mode, DataMode::Binary).ok(),
        i if NestedAction::supports(i) => NestedAction::read(i, &mut r, bytes, true)?
            .encode(mode)
            .ok(),
        i if OrderAction::supports(i) => OrderAction::read(i, &mut r, bytes)?.encode(mode).ok(),
        i => L1Action::read(i, &mut r, bytes)?.encode(mode).ok(),
    }
}

impl<'a> super::SignedAction<'a> {
    /// Convert a supported compact or named body to its named binary signing
    /// form. Hex mode needs scratch space for the decoded EVM data, if any.
    /// Return None for unmodeled schemas or noncanonical fields.
    pub fn signing_body(&self, data: DataMode, scratch: &mut [u8]) -> Option<Vec<u8>> {
        signing_map(self.action, data, scratch, true)
    }

    pub fn action_variant(&self, mode: ContainerMode) -> Option<&'static ActionVariantInfo> {
        framed_variant(self.action, mode)
    }

    /// Decode a complete emitted envelope in array or map mode. The nested
    /// action is framed and borrowed, without interpreting its execution fields.
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut r = Reader::named(bytes);
        let record = r.signed()?;
        r.input.is_empty().then_some(record)
    }

    /// Read a complete, single-mode array. Allocate only as records are read.
    pub fn decode_batch(bytes: &'a [u8]) -> Option<Vec<Self>> {
        let mut r = Reader::named(bytes);
        let count = r.array_len()?;
        let width = match count {
            0..=15 => 1,
            16..=65535 => 3,
            _ => 5,
        };
        if bytes.len() - r.input.len() != width || count > r.input.len() {
            return None;
        }
        let mut records = Vec::new();
        for _ in 0..count {
            let mode = r.mode;
            let action = r.signed()?;
            if !records.is_empty() && mode != r.mode {
                return None;
            }
            records.push(action);
        }
        r.input.is_empty().then_some(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_action_parse_rejects_noncanonical_multisig_outer_encoding() {
        let mut chain_id_le = [0u8; 32];
        chain_id_le[0] = 1;
        let payload = MultiSigPayload {
            payload_multi_sig_user: [0x11; 20],
            outer_signer: [0x22; 20],
        };
        let inner = b"\x81\xa4type\xa4noop";

        // 1) Empty signatures array spliced from fixarray (0x90) to array16 (0xdc, 0x00, 0x00).
        let canonical_empty = MultiSigEnvelope {
            signature_chain_id_le: chain_id_le,
            signatures: &[],
            payload,
            msgpack_action: inner,
        }
        .encode()
        .unwrap();
        assert!(NamedAction::parse(&canonical_empty).is_some());

        let sig_pos = canonical_empty.iter().position(|&b| b == 0x90).unwrap();
        let mut bad_array = canonical_empty.clone();
        bad_array.splice(sig_pos..sig_pos + 1, [0xdc, 0x00, 0x00]);
        assert!(DecodedMultiSig::decode(&bad_array).is_none());
        assert!(
            NamedAction::parse(&bad_array).is_none(),
            "NamedAction::parse must reject non-canonical array16 signatures header"
        );

        // 2) Non-minimal uint8 v=27 ([0xcc, 0x1b]) and non-canonical str8 "type" key.
        let mut sig = [0u8; 65];
        sig[0] = 1;
        sig[32] = 2;
        sig[64] = 27;
        let canonical_one = MultiSigEnvelope {
            signature_chain_id_le: chain_id_le,
            signatures: &[sig],
            payload,
            msgpack_action: inner,
        }
        .encode()
        .unwrap();
        assert!(NamedAction::parse(&canonical_one).is_some());

        let v_pos = canonical_one
            .windows(3)
            .position(|w| w == [0xa1, b'v', 27])
            .unwrap()
            + 2;
        let mut bad_v = canonical_one.clone();
        bad_v.splice(v_pos..v_pos + 1, [0xcc, 27]);
        assert!(DecodedMultiSig::decode(&bad_v).is_none());
        assert!(
            NamedAction::parse(&bad_v).is_none(),
            "NamedAction::parse must reject non-minimal uint8 v encoding"
        );

        let mut bad_key = canonical_one.clone();
        assert_eq!(&bad_key[1..6], b"\xa4type");
        bad_key.splice(1..2, [0xd9, 0x04]);
        assert!(DecodedMultiSig::decode(&bad_key).is_none());
        assert!(
            NamedAction::parse(&bad_key).is_none(),
            "NamedAction::parse must reject non-canonical str8 key encoding"
        );
    }
}
