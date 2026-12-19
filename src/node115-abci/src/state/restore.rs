//! Verified checkpoint state restore and post-restore reset sequence at node #115
//! `0x3c12800..0x3c12af5` (`l1/src/abci/state.rs:76..82`).
//!
//! The external lookup, loader, and subsystem hooks are boundaries modeled via
//! [`RestoreRuntime`]. Unresolved native semantics of the lazy initializer at
//! `0x64f01c0` (`0x1568de0`), the `+0x39b0 = 2` state marker, and the four
//! post-restore subsystem calls (`0x420b9c0`, `0x3c374e0`, `0x420b900`, `0x3bec320`)
//! remain open and are not overclaimed here.

use std::fmt::Debug;

/// State tag literal passed to the loader path resolver (`0x6476768 -> 0x7bb4f8`).
pub const ABCI_STATE_TAG: &str = "abci_state";

/// Post-restore marker stored at `[S + 0x39b0]` (`0x3c1296f`).
pub const POST_RESTORE_MARKER: u8 = 2;

/// Owned checkpoint restore request (`dir` + requested `height`).
#[repr(C)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreRequest {
    pub dir: String,
    pub height: u64,
}

/// Logical projection of the state words touched by the verified restore path.
/// The suffixes identify native offsets. This is not a serialized state layout.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RestoreFields {
    pub height_10: u64,
    pub counter_18: u64,
    pub saved_20: u64,
    pub persisted_height_28: u64,
    pub current_30: u64,
    pub staking_df0: u64,
    pub subsystem_ef8: u64,
    pub scheduled_freeze_10e8: u64,
    pub marker_39b0: u8,
    pub lhvt_seal_3e28: u16,
    pub advt_seal_3ee0: u16,
}

/// Loader choice at 0x422e4f7. The fallback format remains opaque.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointFormat {
    Other,
    Rmp,
}

/// Logical inputs to the two checkpoint decoders. The two slices initially
/// alias the same full buffer. Offset names leave their later roles open.
#[derive(Debug, PartialEq, Eq)]
pub enum DecoderInput<'a> {
    Rmp {
        span_00: &'a [u8],
        span_10: &'a [u8],
        byte_20: u8,
        word_22: u16,
        byte_24: u8,
        argument: u32,
    },
    Other {
        span_00: &'a [u8],
        words_10: [u64; 2],
        span_20: &'a [u8],
    },
}

/// Arguments to the scalar visitors at 0x341ff00. Reading the argument
/// does not imply acceptance by the checkpoint visitor. Preserve float bits.
#[derive(Debug, PartialEq, Eq)]
pub enum CheckpointScalar {
    Null,
    Bool(bool),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    I8(i8),
    I16(i16),
    I32(i32),
    I64(i64),
    F32Bits(u32),
    F64Bits(u64),
}

/// First dispatch in the checkpoint Rmp decoder, before visiting any elements.
#[derive(Debug, PartialEq, Eq)]
pub enum CheckpointPrefix<'a> {
    /// Raw bytes before the string validation call at 0x3267467.
    Str(&'a [u8]),
    Binary(&'a [u8]),
    Scalar(CheckpointScalar),
    Map(u32),
    Array(u32),
    /// Unsupported dispatch. The caller still owns the entire input.
    Deferred,
}

/// Root map dispatch before any Exchange has been installed.
#[derive(Debug, PartialEq, Eq)]
pub enum RootKey {
    Exchange,
    Unknown,
    /// Other marker families or a cached marker. Cursor unchanged.
    Deferred,
}

/// Position reached while seeking the first Exchange. Counts exclude
/// the current pair or array element unless the key itself is deferred.
#[derive(Debug, PartialEq, Eq)]
pub enum RootDispatch<'a> {
    MapExchange { remaining: u32 },
    ArrayExchange { remaining: u32 },
    DeferredKey { pairs: u32 },
    Other(CheckpointPrefix<'a>),
}

const MISSING_EXCHANGE: &str = "missing field `exchange`";
const EMPTY_STATE: &str = "invalid length 0, expected struct AbciStateDe with 1 element";

impl CheckpointPrefix<'_> {
    /// 0x2f909a0 receives the entire binary body as a sequence. The
    /// first field expects Exchange, so even a single byte fails there.
    pub fn binary_rejection(&self, store: impl FnOnce(String) -> u64) -> Option<DecoderError> {
        let Self::Binary(body) = self else {
            return None;
        };
        let message = match body.first() {
            None => EMPTY_STATE.to_owned(),
            Some(byte) => format!("invalid type: integer `{byte}`, expected struct Exchange"),
        };
        Some(DecoderError::owned_rmp(message, store))
    }

    /// The top-level AbciStateDe visitor rejects even valid strings.
    /// Return an offline handle from store for the owned tag-6 diagnostic.
    /// Invalid UTF-8 replaces the temporary byte-array rejection at
    /// 0x3267579, so no text allocation needs to escape in that case.
    pub fn string_rejection(&self, store: impl FnOnce(String) -> u64) -> Option<DecoderError> {
        let Self::Str(bytes) = self else {
            return None;
        };
        let words = match std::str::from_utf8(bytes) {
            Ok(text) => {
                let message = format!("invalid type: string {text:?}, expected struct AbciStateDe");
                return Some(DecoderError::owned_rmp(message, store));
            }
            Err(error) => {
                let reason = error.error_len().map_or(0, |n| 1 | ((n as u64) << 8));
                [7, error.valid_up_to() as u64, reason, 0]
            }
        };
        Some(DecoderError::Rmp(words))
    }
}

impl<'a> DecoderInput<'a> {
    /// Enter the root visitor. Nonempty containers stop before the first
    /// key (0x3266718) or Exchange call (0x3266e6b), with depth charged.
    /// Scalar arguments and deferred markers still need further dispatch.
    /// The store callback retains owned diagnostics using offline handles.
    pub fn read_root_prefix(
        &mut self,
        store: impl FnOnce(String) -> u64,
    ) -> Result<CheckpointPrefix<'a>, DecoderError> {
        use CheckpointPrefix::*;
        let prefix = self.read_prefix()?;
        let error = match &prefix {
            Str(_) => prefix.string_rejection(store),
            Binary(_) => prefix.binary_rejection(store),
            Array(count) | Map(count) => {
                self.enter_container()?;
                if *count != 0 {
                    return Ok(prefix);
                }
                let message = match prefix {
                    Map(_) => MISSING_EXCHANGE,
                    _ => EMPTY_STATE,
                };
                Some(DecoderError::owned_rmp(message.to_owned(), store))
            }
            Scalar(_) | Deferred => None,
        };
        error.map_or(Ok(prefix), Err)
    }

    /// Follow the root loop at 0x326670d up to the first Exchange value.
    /// Consume each unknown field with the ignored-value rules at 0x31d5e50.
    pub fn seek_exchange(
        &mut self,
        mut store: impl FnMut(String) -> u64,
    ) -> Result<RootDispatch<'a>, DecoderError> {
        use RootDispatch::*;
        let root = self.read_root_prefix(&mut store)?;
        let pairs = match root {
            CheckpointPrefix::Array(n) => {
                return Ok(ArrayExchange { remaining: n - 1 });
            }
            CheckpointPrefix::Map(n) => n,
            other => return Ok(Other(other)),
        };
        for remaining in (0..pairs).rev() {
            match self.read_root_key()? {
                RootKey::Exchange => return Ok(MapExchange { remaining }),
                RootKey::Deferred => {
                    // 0x33e4c40 routes even signed zero to an invalid-type
                    // visitor. Only unsigned zero selects Exchange.
                    if matches!(
                        self,
                        Self::Rmp {
                            byte_20: 1,
                            argument: 0,
                            span_10: [0xc0 | 0xc2 | 0xc3 | 0xd0..=0xd3 | 0xe0..=0xff, ..],
                            ..
                        }
                    ) {
                        use CheckpointScalar::*;
                        let CheckpointPrefix::Scalar(key) = self.read_prefix()? else {
                            unreachable!()
                        };
                        let invalid = |kind: std::fmt::Arguments<'_>| {
                            format!("invalid type: {kind}, expected field identifier")
                        };
                        let message = match key {
                            Null => invalid(format_args!("unit value")),
                            Bool(b) => invalid(format_args!("boolean `{b}`")),
                            I8(n) => invalid(format_args!("integer `{n}`")),
                            I16(n) => invalid(format_args!("integer `{n}`")),
                            I32(n) => invalid(format_args!("integer `{n}`")),
                            I64(n) => invalid(format_args!("integer `{n}`")),
                            _ => unreachable!(),
                        };
                        return Err(DecoderError::owned_rmp(message, store));
                    }
                    // Container keys require the caller's diagnostic store.
                    // Both visitors reject before reading any children.
                    if matches!(
                        self,
                        Self::Rmp {
                            byte_20: 1,
                            argument: 0,
                            span_10: [0x80..=0x9f | 0xdc..=0xdf, ..],
                            ..
                        }
                    ) {
                        let kind = match self.read_prefix()? {
                            CheckpointPrefix::Map(_) => "map",
                            CheckpointPrefix::Array(_) => "sequence",
                            _ => unreachable!(),
                        };
                        self.enter_container()?;
                        return Err(DecoderError::owned_rmp(
                            format!("invalid type: {kind}, expected field identifier"),
                            store,
                        ));
                    }
                    return Ok(DeferredKey {
                        pairs: remaining + 1,
                    });
                }
                RootKey::Unknown => self.skip_ignored()?,
            }
        }
        Err(DecoderError::owned_rmp(MISSING_EXCHANGE.to_owned(), store))
    }

    /// Consume one complete value with the ignored-value rules at 0x31d5e50
    /// and return its encoded bytes. MessagePack input only.
    pub fn take_ignored(&mut self) -> Result<&'a [u8], DecoderError> {
        let Self::Rmp { span_10: before, .. } = *self else {
            return Err(DecoderError::Other(0));
        };
        self.skip_ignored()?;
        let Self::Rmp { span_10: after, .. } = *self else {
            unreachable!()
        };
        Ok(&before[..before.len() - after.len()])
    }

    /// Charge one nesting level for a container just read with
    /// [`Self::read_prefix`], as the root visitor does before its first key.
    pub fn enter(&mut self) -> Result<(), DecoderError> {
        if !matches!(self, Self::Rmp { .. }) {
            return Err(DecoderError::Other(0));
        }
        self.enter_container()
    }

    /// Give back the level charged by [`Self::enter`] once the container's
    /// last element is read, as a completed loop does at 0x31d6031.
    pub fn leave(&mut self) {
        if let Self::Rmp { word_22, .. } = self {
            *word_22 += 1;
        }
    }

    // Simulate the recursive calls with one counter per open container.
    // A map reads two arbitrary values per pair, including the key.
    fn skip_ignored(&mut self) -> Result<(), DecoderError> {
        use CheckpointPrefix::*;
        let mut parents = Vec::new();
        let mut pending = 1u64;
        loop {
            if pending == 0 {
                let Some(outer) = parents.pop() else {
                    return Ok(());
                };
                // Only a completed loop restores depth (0x31d6031).
                let Self::Rmp { word_22, .. } = self else {
                    unreachable!()
                };
                *word_22 += 1;
                pending = outer;
                continue;
            }
            pending -= 1;
            if let Self::Rmp {
                span_10: [0xc7..=0xc9 | 0xd4..=0xd8, ..],
                ..
            } = self
            {
                self.skip_extension()?;
                continue;
            }
            // Truncated scalar arguments in 0x14ba530 use a distinct
            // static IO descriptor, even though its text is identical.
            let numeric = matches!(
                self,
                Self::Rmp {
                    span_10: [0xca..=0xd3, ..],
                    ..
                }
            );
            let eof = if numeric { 0x63f8470 } else { 0x64622f0 };
            let children = match self.read_prefix_with_eof(eof)? {
                Map(n) => 2 * u64::from(n),
                Array(n) => u64::from(n),
                Str(_) | Binary(_) | Scalar(_) => continue,
                Deferred => unreachable!("uncached RMP marker after extension dispatch"),
            };
            self.enter_container()?;
            parents.push(pending);
            pending = children;
        }
    }

    fn enter_container(&mut self) -> Result<(), DecoderError> {
        let Self::Rmp { word_22, .. } = self else {
            unreachable!()
        };
        *word_22 = word_22.checked_sub(1).expect("checkpoint depth underflow");
        if *word_22 == 0 {
            return Err(DecoderError::Rmp([8, 0, 0, 0]));
        }
        Ok(())
    }

    // 0x31d63be charges depth after the length but before the type byte.
    // The type and body errors both restore it at 0x31d6420.
    fn skip_extension(&mut self) -> Result<(), DecoderError> {
        let Self::Rmp { span_10, .. } = self else {
            unreachable!()
        };
        let (&marker, rest) = span_10.split_first().unwrap();
        *span_10 = rest;
        let size = match marker {
            0xd4..=0xd8 => 1usize << (marker - 0xd4),
            0xc7..=0xc9 => {
                let width = 1usize << (marker - 0xc7);
                let Some((length, tail)) = rest.split_at_checked(width) else {
                    *span_10 = &rest[rest.len()..];
                    return Err(DecoderError::Rmp([1, 0x64622f0, 0, 0]));
                };
                *span_10 = tail;
                length.iter().fold(0usize, |n, &b| n << 8 | usize::from(b))
            }
            _ => unreachable!(),
        };
        self.enter_container()?;
        let Self::Rmp {
            span_10, word_22, ..
        } = self
        else {
            unreachable!()
        };
        *word_22 += 1;
        let (_, payload) = span_10
            .split_first()
            .ok_or(DecoderError::Rmp([1, 0x64622f0, 0, 0]))?;
        *span_10 = payload;
        *span_10 = payload
            .get(size..)
            .ok_or(DecoderError::Rmp([1, 0x25_0000_0003, 0, 0]))?;
        Ok(())
    }

    /// Read the next key of a nonempty root map (0x3266718). Leave the
    /// value for Exchange (0x32caf70) or the ignored-value reader (0x31d5e50).
    pub fn read_root_key(&mut self) -> Result<RootKey, DecoderError> {
        let Self::Rmp {
            byte_20: 1,
            argument: 0,
            span_10,
            ..
        } = self
        else {
            return Ok(RootKey::Deferred);
        };
        if !matches!(
            span_10.first(),
            None | Some(0x00..=0x7f | 0xa0..=0xbf | 0xc1 | 0xc4..=0xc6 | 0xcc..=0xcf | 0xd9..=0xdb)
        ) {
            return Ok(RootKey::Deferred);
        }
        // Invalid UTF-8 takes the byte comparison at 0x3266a49. Valid
        // strings and binary keys compare against the same eight bytes.
        use CheckpointScalar::{U8, U16, U32, U64};
        match self.read_prefix()? {
            // 0x33e4c40 sets the unknown-field flag for any nonzero index.
            CheckpointPrefix::Scalar(U8(0) | U16(0) | U32(0) | U64(0)) => Ok(RootKey::Exchange),
            CheckpointPrefix::Scalar(_) => Ok(RootKey::Unknown),
            CheckpointPrefix::Str(key) | CheckpointPrefix::Binary(key) => {
                Ok(if key == b"exchange" {
                    RootKey::Exchange
                } else {
                    RootKey::Unknown
                })
            }
            _ => unreachable!(),
        }
    }

    /// Read one fresh marker at 0x3266520. Only the second span advances.
    /// The error image zeros unused padding and retains ELF descriptor VAs.
    pub fn read_prefix(&mut self) -> Result<CheckpointPrefix<'a>, DecoderError> {
        self.read_prefix_with_eof(0x64622f0)
    }

    fn read_prefix_with_eof(
        &mut self,
        descriptor: u64,
    ) -> Result<CheckpointPrefix<'a>, DecoderError> {
        use CheckpointPrefix::*;
        let Self::Rmp {
            span_10: cursor,
            byte_20: 1,
            argument: 0,
            ..
        } = self
        else {
            return Ok(Deferred);
        };
        let eof = |stage| DecoderError::Rmp([stage, descriptor, 0, 0]);
        let (&marker, rest) = cursor.split_first().ok_or_else(|| eof(0))?;
        let width = match marker {
            0x00..=0xc3 | 0xe0..=0xff => 0,
            0xc4 | 0xcc | 0xd0 | 0xd9 => 1,
            0xc5 | 0xcd | 0xd1 | 0xda | 0xdc | 0xde => 2,
            0xc6 | 0xca | 0xce | 0xd2 | 0xdb | 0xdd | 0xdf => 4,
            0xcb | 0xcf | 0xd3 => 8,
            _ => return Ok(Deferred),
        };
        let Some((field, tail)) = rest.split_at_checked(width) else {
            // The short length read drains even an incomplete field.
            *cursor = &rest[rest.len()..];
            return Err(eof(1));
        };
        *cursor = tail;
        use CheckpointScalar as S;
        let scalar = match marker {
            0x00..=0x7f => S::U8(marker),
            0xe0..=0xff => S::I8(marker as i8),
            0xc0 => S::Null,
            0xc2 | 0xc3 => S::Bool(marker == 0xc3),
            0xca => S::F32Bits(u32::from_be_bytes(field.try_into().unwrap())),
            0xcb => S::F64Bits(u64::from_be_bytes(field.try_into().unwrap())),
            0xcc => S::U8(field[0]),
            0xcd => S::U16(u16::from_be_bytes(field.try_into().unwrap())),
            0xce => S::U32(u32::from_be_bytes(field.try_into().unwrap())),
            0xcf => S::U64(u64::from_be_bytes(field.try_into().unwrap())),
            0xd0 => S::I8(field[0] as i8),
            0xd1 => S::I16(i16::from_be_bytes(field.try_into().unwrap())),
            0xd2 => S::I32(i32::from_be_bytes(field.try_into().unwrap())),
            0xd3 => S::I64(i64::from_be_bytes(field.try_into().unwrap())),
            _ => return Self::read_compound(marker, field, cursor),
        };
        Ok(Scalar(scalar))
    }

    fn read_compound(
        marker: u8,
        field: &[u8],
        cursor: &mut &'a [u8],
    ) -> Result<CheckpointPrefix<'a>, DecoderError> {
        use CheckpointPrefix::*;
        let tail = *cursor;
        let count = field.iter().fold(0u32, |n, &b| (n << 8) | u32::from(b));
        match marker {
            0x80..=0x8f => Ok(Map(u32::from(marker & 15))),
            0x90..=0x9f => Ok(Array(u32::from(marker & 15))),
            0xa0..=0xbf | 0xc4..=0xc6 | 0xd9..=0xdb => {
                let len = if marker < 0xc0 {
                    usize::from(marker & 31)
                } else {
                    count as usize
                };
                // A short body leaves its bytes unread (0x3267287).
                let (body, remaining) = tail
                    .split_at_checked(len)
                    .ok_or(DecoderError::Rmp([1, 0x25_0000_0003, 0, 0]))?;
                *cursor = remaining;
                if (0xc4..=0xc6).contains(&marker) {
                    Ok(Binary(body))
                } else {
                    Ok(Str(body))
                }
            }
            0xde | 0xdf => Ok(Map(count)),
            0xdc | 0xdd => Ok(Array(count)),
            0xc1 => Err(DecoderError::Rmp([0xc102, 0, 0, 0])),
            _ => unreachable!(),
        }
    }
}

/// Initialized offline images of decoder outputs. Words are opaque handles,
/// never native pointers to dereference or a promise about Rust enum layout.
#[derive(Debug, PartialEq, Eq)]
pub enum DecoderReturn {
    Rmp([u64; 4]),
    Other { status: u64, payload: u64 },
}

#[derive(Debug, PartialEq, Eq)]
pub enum DecoderError {
    Rmp([u64; 4]),
    Other(u64),
}

/// External formatter, storage and destructor boundaries. All handles are
/// offline identifiers. Never interpret fixture words as process addresses.
pub trait DecoderDiagnostics {
    type Error: Debug;
    fn detail(error: &DecoderError) -> String;
    fn wrap(message: String) -> Self::Error;
    /// First three words of the fallback's 40-byte allocation.
    fn other_header(handle: u64) -> [u64; 3];
    /// Helper 0x4232440 receives the field at offset eight.
    fn drop_nested(error: &DecoderError);
    fn release(handle: u64, size: u64);
}

/// Offline storage operations for the tagged error at record offset eight.
/// Implementations supply stable snapshots and non-panicking releases.
pub trait NestedStorage: DecoderDiagnostics {
    /// Data and vtable handles in the untagged 24-byte allocation.
    fn object(base: u64) -> [u64; 2];
    /// Destructor handle, size and alignment.
    fn layout(table: u64) -> [u64; 3];
    fn destroy(function: u64, data: u64);
    fn release_data(data: u64, size: u64, flags: u32);
}

struct Cleanup<F: Fn()>(F);
impl<F: Fn()> Drop for Cleanup<F> {
    fn drop(&mut self) {
        (self.0)()
    }
}

/// In-memory checkpoint type mismatch at error offsets +1 and +2.
/// The tag selects a variant at 0x943edc. It is not a wire byte.
#[repr(u8)]
#[derive(Debug, PartialEq, Eq)]
pub enum CheckpointMarker {
    FixPos(u8) = 0,
    FixNeg(i8) = 0xe0,
    FixMap(u8) = 0x80,
    FixArray(u8) = 0x90,
    FixStr(u8) = 0xa0,
    Null = 0xc0,
    Reserved,
    False,
    True,
    Bin8,
    Bin16,
    Bin32,
    Ext8,
    Ext16,
    Ext32,
    F32,
    F64,
    U8,
    U16,
    U32,
    U64,
    I8,
    I16,
    I32,
    I64,
    FixExt1,
    FixExt2,
    FixExt4,
    FixExt8,
    FixExt16,
    Str8,
    Str16,
    Str32,
    Array16,
    Array32,
    Map16,
    Map32,
}

impl CheckpointMarker {
    pub fn from_record([tag, value]: [u8; 2]) -> Option<Self> {
        use CheckpointMarker::*;
        Some(match tag {
            0 => FixPos(value),
            0x80 => FixMap(value),
            0x90 => FixArray(value),
            0xa0 => FixStr(value),
            0xe0 => FixNeg(value as i8),
            0xc0 => Null,
            0xc1 => Reserved,
            0xc2 => False,
            0xc3 => True,
            0xc4 => Bin8,
            0xc5 => Bin16,
            0xc6 => Bin32,
            0xc7 => Ext8,
            0xc8 => Ext16,
            0xc9 => Ext32,
            0xca => F32,
            0xcb => F64,
            0xcc => U8,
            0xcd => U16,
            0xce => U32,
            0xcf => U64,
            0xd0 => I8,
            0xd1 => I16,
            0xd2 => I32,
            0xd3 => I64,
            0xd4 => FixExt1,
            0xd5 => FixExt2,
            0xd6 => FixExt4,
            0xd7 => FixExt8,
            0xd8 => FixExt16,
            0xd9 => Str8,
            0xda => Str16,
            0xdb => Str32,
            0xdc => Array16,
            0xdd => Array32,
            0xde => Map16,
            0xdf => Map32,
            _ => return None,
        })
    }
}

/// External display arguments for the checkpoint Rmp error formatter.
/// Text uses an offline handle and byte length. Marker includes both bytes
/// following the error tag so the renderer can inspect the variant payload.
#[derive(Debug, PartialEq, Eq)]
pub enum RmpArgument {
    Io(u64),
    Marker([u8; 2]),
    Text { handle: u64, len: u64 },
}

impl RmpArgument {
    /// Resolve an inline text slice or a tag-zero I/O message from relocated
    /// little-endian snapshots. Each lookup returns bytes starting at that
    /// handle. No native addresses are dereferenced.
    pub fn borrowed_text<'a>(&self, lookup: impl Fn(u64) -> Option<&'a [u8]>) -> Option<&'a str> {
        let (handle, len) = match *self {
            Self::Text { handle, len } => (handle, len),
            Self::Io(word) if word & 3 == 0 => {
                let header = lookup(word)?;
                (snapshot_word(header, 0)?, snapshot_word(header, 8)?)
            }
            _ => return None,
        };
        if len == 0 {
            return Some("");
        }
        let bytes = lookup(handle)?.get(..usize::try_from(len).ok()?)?;
        std::str::from_utf8(bytes).ok()
    }
}

fn snapshot_word(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

// High dword order in the #115 Display tables at 0x94a580 and 0x94a6d0.
// Do not transmute fixture data into the host's non-exhaustive ErrorKind.
const IO_KINDS: [&str; 42] = [
    "entity not found",
    "permission denied",
    "connection refused",
    "connection reset",
    "host unreachable",
    "network unreachable",
    "connection aborted",
    "not connected",
    "address in use",
    "address not available",
    "network down",
    "broken pipe",
    "entity already exists",
    "operation would block",
    "not a directory",
    "is a directory",
    "directory not empty",
    "read-only filesystem or storage medium",
    "filesystem loop or indirection limit (e.g. symlink loop)",
    "stale network file handle",
    "invalid input parameter",
    "invalid data",
    "timed out",
    "write zero",
    "no storage space",
    "seek on unseekable file",
    "quota exceeded",
    "file too large",
    "resource busy",
    "executable file busy",
    "deadlock",
    "cross-device link or rename",
    "too many links",
    "invalid filename",
    "argument list too long",
    "operation interrupted",
    "unsupported",
    "unexpected end of file",
    "out of memory",
    "in progress",
    "other error",
    "uncategorized error",
];

impl DecoderError {
    fn owned_rmp(message: String, store: impl FnOnce(String) -> u64) -> Self {
        let capacity = message.capacity() as u64;
        let len = message.len() as u64;
        Self::Rmp([6, capacity, store(message), len])
    }

    /// Resolve markers and inline I/O kinds locally, leaving other I/O and
    /// text handles to the caller. Reject invalid marker and kind records.
    pub fn checkpoint_detail(&self, render: impl FnOnce(RmpArgument) -> String) -> Option<String> {
        if let Self::Rmp([header, word, ..]) = *self {
            let [tag, variant, value, ..] = header.to_le_bytes();
            if tag <= 1 && word & 3 == 3 {
                let message = IO_KINDS.get((word >> 32) as usize)?;
                return self.rmp_detail(|_| (*message).into());
            }
            if tag == 2 {
                let marker = CheckpointMarker::from_record([variant, value])?;
                return self.rmp_detail(|_| format!("{:?}", &marker));
            }
        }
        self.rmp_detail(render)
    }

    /// Resolve packed OS errors using a supplied XSI strerror_r result.
    /// Other records follow checkpoint_detail. No host locale or pointer
    /// lookup is required. Reject negative status (native panic path) and
    /// unterminated fixtures instead of reading past the buffer.
    pub fn checkpoint_detail_with_os(
        &self,
        strerror: impl FnOnce(i32, &mut [u8; 128]) -> i32,
        render: impl FnOnce(RmpArgument) -> String,
    ) -> Option<String> {
        if let Self::Rmp([header, word, ..]) = *self {
            if header as u8 <= 1 && word & 3 == 2 {
                let code = (word >> 32) as i32;
                let mut buffer = [0; 128];
                if strerror(code, &mut buffer) < 0 {
                    return None;
                }
                let end = buffer.iter().position(|&byte| byte == 0)?;
                let message = String::from_utf8_lossy(&buffer[..end]);
                return self.rmp_detail(|_| format!("{message} (os error {code})"));
            }
        }
        self.checkpoint_detail(render)
    }

    /// Format a checkpoint diagnostic against immutable, relocated snapshots.
    /// For a custom I/O error the caller models Display(function, receiver).
    /// No captured function is called. Missing records or failed formatting
    /// propagate as None.
    pub fn checkpoint_detail_from_snapshot<'a>(
        &self,
        lookup: impl Fn(u64) -> Option<&'a [u8]>,
        strerror: impl FnOnce(i32, &mut [u8; 128]) -> i32,
        display: impl FnOnce(u64, u64) -> Option<String>,
    ) -> Option<String> {
        let Self::Rmp([header, word, handle, len]) = *self else {
            return None;
        };
        let message = match header as u8 {
            0 | 1 if word & 3 == 1 => {
                let object = lookup(word - 1)?;
                let receiver = snapshot_word(object, 0)?;
                let table = lookup(snapshot_word(object, 8)?)?;
                let function = snapshot_word(table, 32)?;
                display(function, receiver)?
            }
            0 | 1 if word & 3 == 0 => RmpArgument::Io(word).borrowed_text(lookup)?.into(),
            5 | 6 => RmpArgument::Text { handle, len }
                .borrowed_text(lookup)?
                .into(),
            _ => return self.checkpoint_detail_with_os(strerror, |_| unreachable!()),
        };
        self.rmp_detail(|_| message)
    }

    /// Detail hook for the nine table entries at 0x944260. Do not index
    /// beyond the table on success records or unrecognized fixture tags.
    pub fn rmp_detail(&self, render: impl FnOnce(RmpArgument) -> String) -> Option<String> {
        let Self::Rmp([header, first, second, third]) = *self else {
            return None;
        };
        let bytes = header.to_le_bytes();
        let text = RmpArgument::Text {
            handle: second,
            len: third,
        };
        Some(match bytes[0] {
            0 => format!(
                "IO error while reading marker: {}",
                render(RmpArgument::Io(first))
            ),
            1 => format!(
                "IO error while reading data: {}",
                render(RmpArgument::Io(first))
            ),
            2 => format!(
                "wrong msgpack marker {}",
                render(RmpArgument::Marker([bytes[1], bytes[2]]))
            ),
            3 => "numeric cast found out of range".into(),
            4 => format!("array had incorrect length, expected {}", header >> 32),
            5 => format!("uncategorized error: {}", render(text)),
            6 => render(text),
            7 => {
                let reason = if second as u8 == 1 {
                    let count = (second >> 8) as u8;
                    format!("invalid utf-8 sequence of {count} bytes from index {first}")
                } else {
                    format!("incomplete utf-8 byte sequence from index {first}")
                };
                format!("string found to be invalid utf8: {reason}")
            }
            8 => "depth limit exceeded".into(),
            _ => return None,
        })
    }

    /// Implementation of the drop_nested hook for storage-backed diagnostics.
    /// Called only for the variants selected by convert.
    pub fn dispose_nested<D: NestedStorage>(&self) {
        let word = match *self {
            Self::Rmp(words) => words[1],
            Self::Other(handle) => D::other_header(handle)[1],
        };
        if word & 3 != 1 {
            return;
        }
        let base = word - 1;
        let [data, table] = D::object(base);
        let [destroy, size, align] = D::layout(table);
        let _object = Cleanup(|| D::release(base, 24));
        let _payload = Cleanup(|| {
            if size != 0 {
                let flags = if align > size || align > 16 {
                    align.trailing_zeros()
                } else {
                    0
                };
                D::release_data(data, size, flags);
            }
        });
        if destroy != 0 {
            D::destroy(destroy, data);
        }
    }

    /// Build the two-argument diagnostic before releasing its source.
    /// The separate outer guard also runs if the nested destructor unwinds.
    pub fn convert<D: DecoderDiagnostics>(self, path: &str) -> D::Error {
        let _outer = Cleanup(|| {
            if let Self::Other(handle) = self {
                D::release(handle, 40);
            }
        });
        let _inner = Cleanup(|| match self {
            Self::Rmp([tag, size, ptr, _]) => match tag as u8 {
                0 | 1 => D::drop_nested(&self),
                5 | 6 if size != 0 => D::release(ptr, size),
                _ => {}
            },
            Self::Other(handle) => match D::other_header(handle) {
                [1, ..] => D::drop_nested(&self),
                [0, ptr, size] if size != 0 => D::release(ptr, size),
                _ => {}
            },
        });
        let prefix = match self {
            Self::Rmp(_) => "rmp_from_slice",
            Self::Other(_) => "serde_json::from_str",
        };
        D::wrap(format!("{prefix}: {path}: {}", D::detail(&self)))
    }
}

impl DecoderReturn {
    /// The Rmp result at rsp+0x68 has a byte discriminator. In contrast
    /// 0x422e636 tests the entire fallback return register against one.
    pub fn into_payload(self) -> Result<u64, DecoderError> {
        match self {
            Self::Rmp(words) if words[0] as u8 == 9 => Ok(words[1]),
            Self::Rmp(words) => Err(DecoderError::Rmp(words)),
            Self::Other { status: 1, payload } => Err(DecoderError::Other(payload)),
            Self::Other { payload, .. } => Ok(payload),
        }
    }
}

impl CheckpointFormat {
    /// 0x422e587 and 0x422e5c1 test for the load error niche (i64::MIN).
    /// Model that niche as Err. Release the buffer before materialization,
    /// including when decoding fails or unwinds.
    pub fn decode_loaded<T, E>(
        self,
        loaded: Result<Vec<u8>, E>,
        decode: impl FnOnce(DecoderInput<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let bytes = loaded?;
        decode(match self {
            Self::Rmp => DecoderInput::Rmp {
                span_00: &bytes,
                span_10: &bytes,
                byte_20: 1,
                word_22: 0x20,
                byte_24: 0,
                argument: 0,
            },
            Self::Other => DecoderInput::Other {
                span_00: &bytes,
                words_10: [0; 2],
                span_20: &bytes,
            },
        })
    }

    /// The resolver supplies a byte span only for tag 9. Scan that entire
    /// span, including any separators, without interpreting it as UTF-8.
    pub fn from_resolution(tag: u8, name: &[u8]) -> Self {
        if tag == 9 && name != b".." {
            if let Some(dot) = name.iter().rposition(|&b| b == b'.') {
                if dot != 0 && name[dot + 1..].eq_ignore_ascii_case(b"rmp") {
                    return Self::Rmp;
                }
            }
        }
        Self::Other
    }
}

/// Boundary hooks executed by [`restore_verified_state`].
pub trait RestoreRuntime: DecoderDiagnostics {
    type Found;
    type LoadContext;
    type Decoded;
    type State;

    fn ensure_config_initialized();
    fn find_checkpoint(dir: &String, height: u64) -> Option<Self::Found>;
    fn resolve_state_tag(tag: &&str) -> String;
    /// Includes the invalid-path error conversion at 0x422e4c1.
    fn validate_path(path: &str) -> Result<(), Self::Error>;
    /// Resolver at 0x5cab560 with fixed request tag 6 and flags 0x0201.
    fn resolve_name(path: &str, leading_slash: bool) -> (u8, Vec<u8>);
    fn load_bytes(path: &str, format: CheckpointFormat) -> Result<Vec<u8>, Self::Error>;
    /// Return the record for the selected decoder.
    fn decode_checkpoint(input: DecoderInput<'_>) -> DecoderReturn;
    fn take_decoded(handle: u64) -> Box<Self::Decoded>;
    /// Materializer at 0x3c2e860. Its result has no second error discriminant.
    fn materialize(
        decoded: Self::Decoded,
        found: Self::Found,
        ctx: Self::LoadContext,
    ) -> Self::State;

    fn fields(state: &mut Self::State) -> &mut RestoreFields;
    fn prepare_staking(state: &mut Self::State, value: u64);
    fn finish_staking(state: &mut Self::State);
    fn reset_ed8(state: &mut Self::State, value: u64);
    fn reset_40c0(state: &mut Self::State);
}

/// The parameter order matters on early return and unwind. The loader
/// boundary at 0x3c13520 releases the context before the found checkpoint.
fn load_state<R: RestoreRuntime>(
    tag: &str,
    found: R::Found,
    ctx: R::LoadContext,
) -> Result<Box<R::State>, R::Error> {
    R::validate_path(tag)?;
    let (kind, name) = R::resolve_name(tag, tag.starts_with('/'));
    let format = CheckpointFormat::from_resolution(kind, &name);
    // Resolution selects the loader. Both loaders still receive the original path.
    let handle = format.decode_loaded(R::load_bytes(tag, format), |input| {
        R::decode_checkpoint(input)
            .into_payload()
            .map_err(|error| error.convert::<R>(tag))
    })?;
    let decoded = R::take_decoded(handle);
    let state = R::materialize(*decoded, found, ctx);
    Ok(Box::new(state))
}

/// Restore a boxed ABCI state checkpoint, assert exact persisted height equality,
/// and apply the ordered post-restore resets before returning ownership.
#[inline(always)]
pub fn restore_verified_state<R: RestoreRuntime>(
    request: RestoreRequest,
    ctx: R::LoadContext,
) -> Box<R::State> {
    R::ensure_config_initialized();
    let height = request.height;
    let dir = request.dir;
    let found = R::find_checkpoint(&dir, height).unwrap();
    let tag = R::resolve_state_tag(&ABCI_STATE_TAG);
    let mut state = load_state::<R>(&tag, found, ctx).unwrap();
    drop(tag);
    let fields = R::fields(&mut state);
    assert_eq!(fields.persisted_height_28, height);
    fields.height_10 = height;
    fields.counter_18 = fields.counter_18.saturating_add(1);
    let value = fields.current_30;
    fields.saved_20 = value;
    fields.scheduled_freeze_10e8 = 0;
    fields.staking_df0 = value;
    R::prepare_staking(&mut state, value);
    R::finish_staking(&mut state);

    // The second load at 0x3c12931 follows both staking calls.
    let fields = R::fields(&mut state);
    let refreshed = fields.current_30;
    fields.subsystem_ef8 = refreshed;
    R::reset_ed8(&mut state, refreshed);
    R::reset_40c0(&mut state);

    let fields = R::fields(&mut state);
    fields.lhvt_seal_3e28 = 0;
    fields.advt_seal_3ee0 = 0;
    fields.marker_39b0 = POST_RESTORE_MARKER;
    state
}
