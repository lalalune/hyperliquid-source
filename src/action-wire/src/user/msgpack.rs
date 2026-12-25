//! Signed-action bodies for the inline and borrowed rmp serializers.
//! All counts are fixmap/fixarray counts in these 20 variants (4..=12).
use super::{AbstractionKind, Field, MultiSigPayload, UserSignedAction};
pub use crate::signed_action_four_field::ContainerMode;
use crate::{eip712, recover, rmp_signable, ActionContext};

mod governance;
pub use governance::{GovernanceBody, GovernanceValue};

/// The serializer's human-readable flag is independent of struct-map mode.
/// 0x226b6e6 selects the representation of the EVM data newtype.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataMode {
    Binary,
    Hex,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LengthOverflow;

impl UserSignedAction<'_> {
    /// Encode the tagged action body. No signature or multisig prefix is
    /// part of this body. Reject lengths that do not fit a MessagePack u32.
    pub fn encode(
        &self,
        mode: ContainerMode,
        data_mode: DataMode,
    ) -> Result<Vec<u8>, LengthOverflow> {
        if let Some(body) = self.governance() {
            let mut bytes = Vec::new();
            body.try_append(&mut bytes, mode, |out, value| value.append(out))?;
            return Ok(bytes);
        }
        let fields = self.action.fields();
        let count = 3 + fields.len() as u8;
        let header = match mode {
            ContainerMode::Map => 0x80 | count,
            ContainerMode::Array => 0x90 | count,
        };
        let mut out = Writer {
            bytes: vec![header],
            mode,
        };
        out.key("type")?;
        out.string(self.action.variant().wire_name)?;
        out.key("signatureChainId")?;
        out.u256(self.signature_chain_id_le)?;
        out.key("hyperliquidChain")?;
        out.string(self.chain.label())?;
        for (name, field) in fields {
            out.key(name)?;
            out.value(field, data_mode)?;
        }
        Ok(out.bytes)
    }
}

impl super::EvmRawTx<'_> {
    /// The data newtype at 0x226b6b0 uses the human-readable flag. Use
    /// a map and binary mode for the L1 signing body.
    pub fn encode(&self, mode: ContainerMode, data: DataMode) -> Result<Vec<u8>, LengthOverflow> {
        let mut out = Vec::new();
        self.try_write(mode, data, |chunk| {
            out.extend_from_slice(chunk);
            Ok::<_, std::convert::Infallible>(())
        })
        .map_err(|error| match error {
            WriteFailure::LengthOverflow => LengthOverflow,
            WriteFailure::Marker(never) | WriteFailure::Data(never) => match never {},
        })?;
        Ok(out)
    }

    /// Borrowed tag 0x8e writer at #115 VA 0x29aabd0. The sink accepts
    /// one whole chunk at a time. Earlier chunks survive a later error.
    pub fn try_write<E>(
        &self,
        mode: ContainerMode,
        data: DataMode,
        mut write: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), WriteFailure<E>> {
        let named = mode == ContainerMode::Map;
        write(&[if named { 0x82 } else { 0x92 }]).map_err(WriteFailure::Marker)?;
        if named {
            write_blob(b"type", true, &mut write)?;
        }
        write_blob(b"evmRawTx", true, &mut write)?;
        if named {
            write_blob(b"data", true, &mut write)?;
        }
        match data {
            DataMode::Binary => write_blob(self.data, false, &mut write),
            DataMode::Hex => {
                let text = prefixed_hex(self.data).map_err(|_| WriteFailure::LengthOverflow)?;
                write_blob(text.as_bytes(), true, &mut write)
            }
        }
    }
}

pub(super) fn prefixed_hex(bytes: &[u8]) -> Result<String, LengthOverflow> {
    if bytes.len() > (u32::MAX as usize - 2) / 2 {
        return Err(LengthOverflow);
    }
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(2 + bytes.len() * 2);
    hex.push_str("0x");
    for byte in bytes {
        hex.push(DIGITS[(byte >> 4) as usize] as char);
        hex.push(DIGITS[(byte & 15) as usize] as char);
    }
    Ok(hex)
}

fn uint_hex(mut id: [u8; 32]) -> String {
    id.reverse();
    let mut hex = prefixed_hex(&id).expect("fixed 32-byte integer");
    let zeros = hex[2..].bytes().take_while(|&b| b == b'0').count();
    hex.drain(2..2 + zeros.min(63));
    hex
}

pub(super) struct Writer {
    pub(super) bytes: Vec<u8>,
    pub(super) mode: ContainerMode,
}

impl Writer {
    pub(super) fn key(&mut self, key: &str) -> Result<(), LengthOverflow> {
        if self.mode == ContainerMode::Map {
            self.string(key)?;
        }
        Ok(())
    }

    fn string(&mut self, s: &str) -> Result<(), LengthOverflow> {
        if s.len() < 32 {
            self.bytes.push(0xa0 | s.len() as u8);
        } else {
            self.length(0xd9, s.len())?;
        }
        self.bytes.extend_from_slice(s.as_bytes());
        Ok(())
    }

    fn length(&mut self, marker: u8, len: usize) -> Result<(), LengthOverflow> {
        let len = u32::try_from(len).map_err(|_| LengthOverflow)?;
        match len {
            0..=0xff => self.bytes.extend([marker, len as u8]),
            0x100..=0xffff => {
                self.bytes.push(marker + 1);
                self.bytes.extend((len as u16).to_be_bytes());
            }
            _ => {
                self.bytes.push(marker + 2);
                self.bytes.extend(len.to_be_bytes());
            }
        }
        Ok(())
    }

    fn u256(&mut self, id: [u8; 32]) -> Result<(), LengthOverflow> {
        self.string(&uint_hex(id))
    }

    fn uint(&mut self, n: u64) {
        let (marker, width) = match n {
            0..=127 => return self.bytes.push(n as u8),
            128..=0xff => (0xcc, 1),
            0x100..=0xffff => (0xcd, 2),
            0x10000..=0xffffffff => (0xce, 4),
            _ => (0xcf, 8),
        };
        self.bytes.push(marker);
        self.bytes.extend_from_slice(&n.to_be_bytes()[8 - width..]);
    }

    pub(super) fn array(&mut self, count: usize) -> Result<(), LengthOverflow> {
        let count = u32::try_from(count).map_err(|_| LengthOverflow)?;
        match count {
            0..=15 => self.bytes.push(0x90 | count as u8),
            16..=65535 => {
                self.bytes.push(0xdc);
                self.bytes.extend((count as u16).to_be_bytes());
            }
            _ => {
                self.bytes.push(0xdd);
                self.bytes.extend(count.to_be_bytes());
            }
        }
        Ok(())
    }

    pub(super) fn signature(&mut self, sig: &[u8; 65]) -> Result<(), LengthOverflow> {
        self.bytes.push(if self.mode == ContainerMode::Map {
            0x83
        } else {
            0x93
        });
        self.key("r")?;
        self.u256(sig[..32].try_into().unwrap())?;
        self.key("s")?;
        self.u256(sig[32..64].try_into().unwrap())?;
        self.key("v")?;
        self.uint(sig[64].into());
        Ok(())
    }

    pub(super) fn value(
        &mut self,
        field: Field<'_>,
        data_mode: DataMode,
    ) -> Result<(), LengthOverflow> {
        match field {
            Field::Text(s) | Field::AgentName(Some(s)) => self.string(s)?,
            Field::AgentName(None) => self.bytes.push(0xc0),
            Field::Address(a) => self.string(&prefixed_hex(&a)?)?,
            Field::Id(id) => self.string(&prefixed_hex(&id)?)?,
            Field::Uint32(n) => self.uint(n.into()),
            Field::Uint64(n) => self.uint(n),
            Field::Bool(b) => self.bytes.push(if b { 0xc3 } else { 0xc2 }),
            Field::Bytes(b) if data_mode == DataMode::Hex => self.string(&prefixed_hex(b)?)?,
            Field::Bytes(b) => {
                self.length(0xc4, b.len())?;
                self.bytes.extend_from_slice(b);
            }
            Field::Abstraction(a) => self.string(match a {
                AbstractionKind::Default => "e",
                AbstractionKind::Disabled => "i",
                AbstractionKind::DexAbstraction => "z",
                AbstractionKind::UnifiedAccount => "u",
                AbstractionKind::PortfolioMargin => "p",
            })?,
            Field::Vote(v) => self.string(v.label())?,
            Field::Category(c) => self.string(c.label())?,
            Field::Encoding(e) => self.string(e.label())?,
        }
        Ok(())
    }
}

impl MultiSigPayload {
    /// 0x421bb70 hashes a tuple of the two fixed-width addresses and the
    /// nested named action. Supply exactly one already encoded action.
    pub fn encode_l1(&self, action: &[u8]) -> Vec<u8> {
        // Both fields are fixed-size, so neither can overflow a u32.
        let mut out = Writer {
            bytes: vec![0x93],
            mode: ContainerMode::Array,
        };
        self.append_addresses(&mut out)
            .expect("fixed 20-byte addresses");
        out.bytes.extend_from_slice(action);
        out.bytes
    }

    fn append_addresses(&self, out: &mut Writer) -> Result<(), LengthOverflow> {
        out.key("multiSigUser")?;
        out.string(&prefixed_hex(&self.payload_multi_sig_user)?)?;
        out.key("outerSigner")?;
        out.string(&prefixed_hex(&self.outer_signer)?)?;
        Ok(())
    }
}

/// Inputs to the outer SendMultiSig digest (0x3c267e0). Each signature is
/// native r_le || s_le || v, omitting the seven bytes of record padding.
#[derive(Clone, Copy, Debug)]
pub struct MultiSigEnvelope<'a> {
    pub signature_chain_id_le: [u8; 32],
    pub signatures: &'a [[u8; 65]],
    pub payload: MultiSigPayload,
    /// One complete named MessagePack action, embedded without a bin header.
    pub msgpack_action: &'a [u8],
}

impl MultiSigEnvelope<'_> {
    /// The hash input has three fields. The outer Action type tag is absent.
    pub fn encode_signable(&self) -> Result<Vec<u8>, LengthOverflow> {
        self.write(false, ContainerMode::Map)
    }

    /// Complete named action for the outer wire serializer, including type.
    pub fn encode(&self) -> Result<Vec<u8>, LengthOverflow> {
        self.write(true, ContainerMode::Map)
    }

    pub(super) fn write(
        &self,
        tagged: bool,
        mode: ContainerMode,
    ) -> Result<Vec<u8>, LengthOverflow> {
        let mut out = Writer {
            bytes: Vec::new(),
            mode,
        };
        out.structure(if tagged { 4 } else { 3 });
        if tagged {
            out.key("type")?;
            out.string("multiSig")?;
        }
        out.key("signatureChainId")?;
        out.u256(self.signature_chain_id_le)?;
        out.key("signatures")?;
        out.array(self.signatures.len())?;
        for sig in self.signatures {
            out.signature(sig)?;
        }
        out.key("payload")?;
        out.structure(3);
        self.payload.append_addresses(&mut out)?;
        out.key("action")?;
        out.bytes.extend_from_slice(self.msgpack_action);
        Ok(out.bytes)
    }

    /// The packed `MultiSigVecData` of 0x3d37e80. `msgpack_action` is then a
    /// whole signed action body with its selector byte.
    pub(super) fn record(&self) -> Result<Vec<u8>, LengthOverflow> {
        let mut out = Writer {
            bytes: Vec::new(),
            mode: ContainerMode::Array,
        };
        out.structure(5);
        out.u256(self.signature_chain_id_le)?;
        out.string(&prefixed_hex(&self.payload.payload_multi_sig_user)?)?;
        out.array(self.signatures.len())?;
        for sig in self.signatures {
            out.signature(sig)?;
        }
        out.string(&prefixed_hex(&self.payload.outer_signer)?)?;
        write_blob(self.msgpack_action, false, &mut |part: &[u8]| {
            out.bytes.extend_from_slice(part);
            Ok::<_, WriteFailure<LengthOverflow>>(())
        })
        .map_err(|_| LengthOverflow)?;
        Ok(out.bytes)
    }

    pub fn signing_digest(&self, context: &ActionContext) -> Result<[u8; 32], LengthOverflow> {
        let hash = rmp_signable::connection_id(
            &self.encode_signable()?,
            context.nonce,
            context.vault_address,
            context.expires_after,
        );
        let mut id = self.signature_chain_id_le;
        id.reverse();
        Ok(eip712::send_multi_sig_digest(
            id,
            context.chain,
            hash,
            context.nonce,
        ))
    }

    /// 0x3d38530 recovers the outer signer. Authorization and quorum
    /// checks against account state are separate from this calculation.
    pub fn recover_signer<C: recover::Secp256k1>(
        &self,
        context: &ActionContext,
        curve: &C,
        signature: &[u8; 65],
    ) -> Result<crate::Address, EnvelopeError> {
        let digest = self
            .signing_digest(context)
            .map_err(EnvelopeError::Length)?;
        recover::recover_address(curve, signature, &digest).map_err(EnvelopeError::Recovery)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    NonceMismatch,
    Length(LengthOverflow),
    Recovery(recover::RecoverError),
}

/// The standalone 0xd7 arm has its own nonce check before the Agent path.
/// The payload dispatcher includes the same body in the ordinary L1 tuple.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentSendAsset<'a> {
    pub destination: &'a str,
    pub source_dex: &'a str,
    pub destination_dex: &'a str,
    pub token: &'a str,
    pub amount: &'a str,
    pub from_sub_account: &'a str,
    pub nonce: u64,
}

impl AgentSendAsset<'_> {
    pub fn encode(&self) -> Result<Vec<u8>, LengthOverflow> {
        super::L1Action::from(*self).encode(ContainerMode::Map)
    }

    pub fn recover_signer<C: recover::Secp256k1>(
        &self,
        context: &ActionContext,
        curve: &C,
        signature: &[u8; 65],
        payload: Option<MultiSigPayload>,
    ) -> Result<crate::Address, EnvelopeError> {
        super::L1Action::from(*self).recover_signer(context, curve, signature, payload)
    }
}

/// Fallible calls below the borrowed field writer at #115 VA 0x282f570.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BroadcasterWrite<'a> {
    Name(&'static str),
    MapOne,
    Evm(&'a [u8; 32]),
    Address(&'a crate::Address),
}

/// MessagePack writers distinguish a failed marker from a failed length
/// or body. A length outside the wire format is rejected before the marker.
#[derive(Debug, PartialEq, Eq)]
pub enum WriteFailure<E> {
    Marker(E),
    Data(E),
    LengthOverflow,
}

fn write_blob<E>(
    bytes: &[u8],
    text: bool,
    write: &mut impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), WriteFailure<E>> {
    use WriteFailure::*;
    let n = u32::try_from(bytes.len()).map_err(|_| LengthOverflow)?;
    if text && n < 32 {
        write(&[0xa0 | n as u8]).map_err(Marker)?;
    } else {
        let first = if text { 0xd9 } else { 0xc4 };
        let (marker, width) = match n {
            0..=255 => (first, 1),
            256..=65535 => (first + 1, 2),
            _ => (first + 2, 4),
        };
        write(&[marker]).map_err(Marker)?;
        write(&n.to_be_bytes()[4 - width..]).map_err(Data)?;
    }
    if !bytes.is_empty() {
        write(bytes).map_err(Data)?;
    }
    Ok(())
}

impl BroadcasterWrite<'_> {
    /// Emit each independently fallible chunk in target order. A sink
    /// implementing Vec growth must accept or reject each slice as a unit.
    pub fn try_write<E>(
        self,
        data: DataMode,
        mut write: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), WriteFailure<E>> {
        let hex = match self {
            Self::MapOne => return write(&[0x81]).map_err(WriteFailure::Marker),
            Self::Name(name) => return write_blob(name.as_bytes(), true, &mut write),
            Self::Evm(id) if data == DataMode::Binary => return write_blob(id, false, &mut write),
            Self::Evm(id) => prefixed_hex(id),
            Self::Address(a) => prefixed_hex(a),
        };
        write_blob(
            hex.expect("fixed broadcaster width").as_bytes(),
            true,
            &mut write,
        )
    }

    pub fn append(self, bytes: &mut Vec<u8>, data: DataMode) {
        self.try_write(data, |chunk| {
            bytes.extend_from_slice(chunk);
            Ok::<_, std::convert::Infallible>(())
        })
        .expect("fixed broadcaster name");
    }
}

impl rmp_signable::Broadcaster {
    /// The envelope mode controls only the field name. Both variants
    /// always write a one-entry map, including in an array envelope.
    pub fn try_append_field<'a, E>(
        &'a self,
        out: &mut Vec<u8>,
        mode: ContainerMode,
        mut write: impl FnMut(&mut Vec<u8>, BroadcasterWrite<'a>) -> Result<(), E>,
    ) -> Result<(), E> {
        use BroadcasterWrite::*;
        if mode == ContainerMode::Map {
            write(out, Name("broadcaster"))?;
        }
        write(out, MapOne)?;
        match self {
            Self::Evm(id) => {
                write(out, Name("Evm"))?;
                write(out, Evm(id))
            }
            Self::Broadcaster(a) => {
                write(out, Name("Broadcaster"))?;
                write(out, Address(a))
            }
        }
    }
}

/// Direct fallible calls from the inline #115 delayed serializer.
/// The broadcaster helper includes the field key in named mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelayedWrite<'a> {
    User(crate::Address),
    Action(&'a [u8]),
    Key(&'static str),
    Unsigned(u64),
    Frontend(bool),
    Nil,
    Broadcaster(rmp_signable::Broadcaster),
}

impl DelayedWrite<'_> {
    /// Perform one call using an already framed action. All other fields
    /// have fixed or bounded sizes that fit MessagePack lengths.
    pub fn append(self, bytes: &mut Vec<u8>, mode: ContainerMode, data: DataMode) {
        let mut out = Writer {
            bytes: std::mem::take(bytes),
            mode,
        };
        match self {
            Self::User(a) => out.value(Field::Address(a), data).unwrap(),
            Self::Action(action) => out.bytes.extend_from_slice(action),
            Self::Key(s) => out.string(s).expect("fixed delayed key"),
            Self::Unsigned(n) => out.uint(n),
            Self::Frontend(b) => out.value(Field::Bool(b), data).unwrap(),
            Self::Nil => out.bytes.push(0xc0),
            Self::Broadcaster(value) => value
                .try_append_field(&mut out.bytes, mode, |buf, op| {
                    op.append(buf, data);
                    Ok::<_, std::convert::Infallible>(())
                })
                .unwrap(),
        }
        *bytes = out.bytes;
    }
}

/// Calls made by the borrowed serializer at #115 VA 0x2755900.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BorrowedWrite<'a> {
    /// Fixed container size, six fields for the envelope or two for its id.
    Header(u8),
    Field(DelayedWrite<'a>),
}

impl BorrowedWrite<'_> {
    pub fn append(self, out: &mut Vec<u8>, mode: ContainerMode, data: DataMode) {
        match self {
            Self::Header(n) => {
                assert!(n < 16);
                out.push(if mode == ContainerMode::Map {
                    0x80 | n
                } else {
                    0x90 | n
                });
            }
            Self::Field(field) => field.append(out, mode, data),
        }
    }
}

impl<'a> rmp_signable::DelayedActionRecord<'a> {
    /// Return None before writing if the nested framing is invalid.
    /// Otherwise preserve the first helper error and all bytes written.
    pub fn try_append<E>(
        &self,
        out: &mut Vec<u8>,
        mode: ContainerMode,
        write: impl FnMut(&mut Vec<u8>, DelayedWrite<'a>) -> Result<(), E>,
    ) -> Option<Result<(), E>> {
        self.action_variant(mode)?;
        Some(self.append_fields(out, mode, write))
    }

    fn append_fields<E>(
        &self,
        out: &mut Vec<u8>,
        mode: ContainerMode,
        mut write: impl FnMut(&mut Vec<u8>, DelayedWrite<'a>) -> Result<(), E>,
    ) -> Result<(), E> {
        self.borrowed_fields(out, mode, |buf, call| match call {
            // The inline writer emits these bytes without a fallible call.
            BorrowedWrite::Header(_)
            | BorrowedWrite::Field(DelayedWrite::Key("user" | "action" | "id")) => {
                call.append(buf, mode, DataMode::Binary);
                Ok(())
            }
            BorrowedWrite::Field(field) => write(buf, field),
        })
    }

    /// Like try_append, with fallible headers and all named keys.
    pub fn try_append_borrowed<E>(
        &self,
        out: &mut Vec<u8>,
        mode: ContainerMode,
        write: impl FnMut(&mut Vec<u8>, BorrowedWrite<'a>) -> Result<(), E>,
    ) -> Option<Result<(), E>> {
        self.action_variant(mode)?;
        Some(self.borrowed_fields(out, mode, write))
    }

    fn borrowed_fields<E>(
        &self,
        out: &mut Vec<u8>,
        mode: ContainerMode,
        mut write: impl FnMut(&mut Vec<u8>, BorrowedWrite<'a>) -> Result<(), E>,
    ) -> Result<(), E> {
        use BorrowedWrite::{Field, Header};
        use DelayedWrite::*;
        let named = mode == ContainerMode::Map;
        write(out, Header(6))?;
        if named {
            write(out, Field(Key("user")))?;
        }
        write(out, Field(User(self.user)))?;
        if named {
            write(out, Field(Key("action")))?;
        }
        write(out, Field(Action(self.action)))?;
        if named {
            write(out, Field(Key("id")))?;
        }
        write(out, Header(2))?;
        let mut write = |buf: &mut Vec<u8>, field| write(buf, Field(field));
        if named {
            write(out, Key("height"))?;
        }
        write(out, Unsigned(self.id.height))?;
        if named {
            write(out, Key("tx_index"))?;
        }
        write(out, Unsigned(self.id.tx_index))?;
        if named {
            write(out, Key("is_frontend"))?;
        }
        write(out, Frontend(self.is_frontend))?;
        if named {
            write(out, Key("expires_after"))?;
        }
        write(out, self.expires_after.map_or(Nil, Unsigned))?;
        write(out, Broadcaster(self.broadcaster))
    }

    /// Emit the six-field envelope with a pre-encoded nested action.
    pub fn encode(&self, mode: ContainerMode, data_mode: DataMode) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        self.try_append(&mut bytes, mode, |buf, value| {
            value.append(buf, mode, data_mode);
            Ok::<_, std::convert::Infallible>(())
        })?
        .unwrap();
        Some(bytes)
    }
}

impl Writer {
    fn signed(&mut self, record: &super::SignedAction<'_>) -> Option<()> {
        record.action_variant(self.mode)?;
        let count = 3
            + u8::from(record.vault_address.is_some())
            + u8::from(record.is_frontend)
            + u8::from(record.expires_after.is_some());
        let header = if self.mode == ContainerMode::Map {
            0x80
        } else {
            0x90
        };
        self.bytes.push(header | count);
        self.key("signature").ok()?;
        self.signature(&record.signature).ok()?;
        if let Some(address) = record.vault_address {
            self.key("vaultAddress").ok()?;
            self.string(&prefixed_hex(&address).ok()?).ok()?;
        }
        self.key("action").ok()?;
        self.bytes.extend_from_slice(record.action);
        if record.is_frontend {
            self.key("isFrontend").ok()?;
            self.bytes.push(0xc3);
        }
        self.key("nonce").ok()?;
        self.uint(record.nonce);
        if let Some(expiry) = record.expires_after {
            self.key("expiresAfter").ok()?;
            self.uint(expiry);
        }
        Some(())
    }
}

impl super::SignedAction<'_> {
    /// Emit one envelope, preserving the caller's encoded child and omitting
    /// absent fields. The caller supplies the child in the requested mode.
    pub fn encode(&self, mode: ContainerMode) -> Option<Vec<u8>> {
        let mut out = Writer {
            bytes: Vec::new(),
            mode,
        };
        out.signed(self)?;
        Some(out.bytes)
    }

    /// Array of signed records at 0x52a3940 and 0x5283290.
    pub fn encode_batch(actions: &[Self], mode: ContainerMode) -> Option<Vec<u8>> {
        let mut out = Writer {
            bytes: Vec::new(),
            mode,
        };
        out.array(actions.len()).ok()?;
        for action in actions {
            out.signed(action)?;
        }
        Some(out.bytes)
    }
}
