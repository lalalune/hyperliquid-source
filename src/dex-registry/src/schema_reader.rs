//! Reload of a HIP-3 `schema` record from MessagePack, as the node #115
//! rmp-serde reader `0x1af49d0` (FDE `[0x1af49d0, 0x1af7887)`) does it.
//!
//! Established by running that reader and every function it reaches from the
//! pinned binary in the offline interpreter (packet
//! `research/work-items/RE-007-i3920-hip3-schema-reader`, `oracle.tsv`). The
//! model returns the decoded record or the error the reader returns, and the
//! number of input bytes the reader consumed before it returned.
//!
//! All MessagePack marker families (`0x00..=0xff`) and reachable visitor paths
//! are grounded against node #115 (`0x1af49d0`, `0x17b9270`, `0x1c31270`,
//! `0x1a568d0`, `0x3423120`).

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    schema::{Hip3Schema, Hip3SchemaField},
    sub_deployers::{Hip3DeployAction, SubDeployers},
    Address,
};

/// The error of a failed reload, by `rmp_serde::decode::Error` variant (the
/// variant byte at `+0x8` of the result).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Variant 0: the input ended where a marker byte was due (io
    /// `UnexpectedEof`, "failed to fill whole buffer").
    InvalidMarkerRead,
    /// Variant 1: the input ended inside a fixed-size payload or a length
    /// (`message` true, "failed to fill whole buffer") or inside the bytes of a
    /// string or byte array (`message` false, bare `UnexpectedEof`).
    InvalidDataRead { message: bool },
    /// Variant 2: a marker of the wrong family where an integer was read
    /// directly. `marker` is the family byte, `len` the length of a fix form.
    TypeMismatch { marker: u8, len: Option<u8> },
    /// Variant 4: an array held more elements than the visitor took; the
    /// value is the number it took.
    LengthMismatch(u32),
    /// Variant 6: a serde error message.
    Syntax(String),
    /// Variant 7: a string field held invalid UTF-8.
    Utf8 { valid_up_to: usize, error_len: Option<u8> },
    /// Reserved for backwards compatibility; all #115 MessagePack paths in
    /// `schema_reader` and `metadata_reader` are modeled.
    Unmodeled(&'static str),
}

/// Result of one reload and the number of input bytes consumed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaRead {
    pub result: Result<Hip3Schema, ReadError>,
    pub consumed: usize,
}

/// Reads one `Hip3Schema` from the front of `input`.
pub fn read_hip3_schema(input: &[u8]) -> SchemaRead {
    let mut rd = Reader { buf: input, pos: 0 };
    let result = rd.schema();
    SchemaRead {
        result,
        consumed: rd.pos,
    }
}

pub(crate) const SCHEMA: &str = "struct Hip3Schema";
pub(crate) const SCHEMA_LEN: &str = "struct Hip3Schema with 7 elements";
pub(crate) const STRING: &str = "a string";
pub(crate) const ADDRESS: &str = "a (both 0x-prefixed or not) hex string or byte array containing 20 bytes";
pub(crate) const L1MAP: &str = "a map or a sequence of tuples";
pub(crate) const TUPLE: &str = "a tuple of size 2";
pub(crate) const NTL: &str = "u64 for NtlPriv";
pub(crate) const NTLI: &str = "i64 for NtliPriv";
pub(crate) const PERP: &str = "tuple struct Perp";
pub(crate) const USER: &str = "tuple struct User";
pub(crate) const SUB_DEPLOYER_ACTION: &str = "enum Hip3SubDeployerActionVariant";
pub(crate) const OUTER: [&str; 17] = [
    "registerAsset",
    "setOracle",
    "insertMarginTable",
    "setFeeRecipient",
    "haltTrading",
    "setMarginTableIds",
    "setOpenInterestCaps",
    "setFundingMultipliers",
    "setMarginModes",
    "setDeployerFees",
    "setFeeScale",
    "setFundingInterestRates",
    "disableDex",
    "setPerpAnnotation",
    "migrateDexQuoteToken",
    "setFundingClamps",
    "hip3Star",
];
pub(crate) const STAR: [&str; 8] = [
    "modifyApproval",
    "modifyBackstopLiquidatorApproval",
    "setReduceOnly",
    "cancel",
    "cancelAll",
    "order",
    "sendAsset",
    "setOracle",
];

/// One MessagePack value head; strings and byte arrays carry their bytes.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Head<'a> {
    Nil,
    Bool(bool),
    UInt(u64),
    Int(i64),
    Float(f64),
    Str(&'a [u8]),
    Bin(&'a [u8]),
    Array(u32),
    Map(u32),
    /// MessagePack extension header (`0xd4..=0xd8`, `0xc7..=0xc9`) carrying
    /// the declared data payload length; the 1-byte ext type and payload bytes
    /// are only consumed by visitors that enter the newtype struct (`IgnoredAny`
    /// and the `User`/`Address` newtype struct).
    Ext(u32),
}

/// Converts an IEEE-754 binary32 bit pattern to binary64 identically to node
/// #115 `0x3423163..0x3423191` (`cvtss2sd` + sign-bit copy via `.rodata`
/// `0x456510`/`0x4559c0`/`0x450180`) and the `visit_f32` error stubs.
pub(crate) fn f32_to_f64_115(bits: u32) -> f64 {
    if (bits & 0x7f80_0000) == 0x7f80_0000 && (bits & 0x007f_ffff) != 0 {
        let sign = u64::from(bits & 0x8000_0000) << 32;
        let payload = u64::from(bits & 0x007f_ffff) << 29;
        f64::from_bits(sign | 0x7ff8_0000_0000_0000 | payload)
    } else {
        f64::from(f32::from_bits(bits))
    }
}

pub(crate) fn syntax(text: String) -> ReadError {
    ReadError::Syntax(text)
}

pub(crate) fn unexpected(head: &Head<'_>) -> String {
    match head {
        Head::Nil => "unit value".into(),
        Head::Bool(b) => format!("boolean `{b}`"),
        Head::UInt(v) => format!("integer `{v}`"),
        Head::Int(v) => format!("integer `{v}`"),
        Head::Float(v) if v.is_finite() && v.fract() == 0.0 => format!("floating point `{v}.0`"),
        Head::Float(v) => format!("floating point `{v}`"),
        Head::Str(b) => match std::str::from_utf8(b) {
            Ok(s) => format!("string {s:?}"),
            Err(_) => "byte array".into(),
        },
        Head::Bin(_) => "byte array".into(),
        Head::Array(_) => "sequence".into(),
        Head::Map(_) => "map".into(),
        Head::Ext(_) => "newtype struct".into(),
    }
}

pub(crate) fn utf8_str(bytes: &[u8]) -> Result<&str, ReadError> {
    std::str::from_utf8(bytes).map_err(|e| ReadError::Utf8 {
        valid_up_to: e.valid_up_to(),
        error_len: e.error_len().map(|n| n as u8),
    })
}

pub(crate) fn invalid_type(head: &Head<'_>, expected: &str) -> ReadError {
    if let Head::Str(b) = head {
        if let Err(err) = utf8_str(b) {
            return err;
        }
    }
    syntax(format!("invalid type: {}, expected {expected}", unexpected(head)))
}

pub(crate) fn invalid_length(len: usize, expected: &str) -> ReadError {
    syntax(format!("invalid length {len}, expected {expected}"))
}

pub(crate) fn utf8(bytes: &[u8]) -> Result<String, ReadError> {
    utf8_str(bytes).map(str::to_owned)
}

/// The marker family of a direct scalar/unit read that met another type.
pub(crate) fn mismatch(marker: u8) -> ReadError {
    let (family, len) = match marker {
        0x00..=0x7f => (0x00, None),
        0x80..=0x8f => (0x80, Some(marker & 0x0f)),
        0x90..=0x9f => (0x90, Some(marker & 0x0f)),
        0xa0..=0xbf => (0xa0, Some(marker & 0x1f)),
        0xe0..=0xff => (0xe0, None),
        _ => (marker, None),
    };
    ReadError::TypeMismatch { marker: family, len }
}

pub(crate) struct Reader<'a> {
    pub(crate) buf: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn marker(&mut self) -> Result<u8, ReadError> {
        let byte = *self.buf.get(self.pos).ok_or(ReadError::InvalidMarkerRead)?;
        self.pos += 1;
        Ok(byte)
    }

    /// A fixed-size payload: on a short input the rest is consumed.
    pub(crate) fn fixed(&mut self, n: usize) -> Result<&'a [u8], ReadError> {
        if self.buf.len() - self.pos < n {
            self.pos = self.buf.len();
            return Err(ReadError::InvalidDataRead { message: true });
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    pub(crate) fn length(&mut self, n: usize) -> Result<usize, ReadError> {
        let b = self.fixed(n)?;
        Ok(b.iter().fold(0usize, |acc, &x| acc << 8 | x as usize))
    }

    /// String or byte-array bytes: on a short input nothing more is consumed.
    pub(crate) fn data(&mut self, n: usize) -> Result<&'a [u8], ReadError> {
        if self.buf.len() - self.pos < n {
            return Err(ReadError::InvalidDataRead { message: false });
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    pub(crate) fn head(&mut self) -> Result<Head<'a>, ReadError> {
        let m = self.marker()?;
        let be = |b: &[u8]| b.iter().fold(0u64, |acc, &x| acc << 8 | u64::from(x));
        Ok(match m {
            0x00..=0x7f => Head::UInt(u64::from(m)),
            0x80..=0x8f => Head::Map(u32::from(m & 0x0f)),
            0x90..=0x9f => Head::Array(u32::from(m & 0x0f)),
            0xa0..=0xbf => {
                let n = usize::from(m & 0x1f);
                Head::Str(self.data(n)?)
            }
            0xc0 => Head::Nil,
            0xc1 => return Err(mismatch(0xc1)),
            0xc2 => Head::Bool(false),
            0xc3 => Head::Bool(true),
            0xc4..=0xc6 => {
                let n = self.length(1 << (m - 0xc4))?;
                Head::Bin(self.data(n)?)
            }
            0xc7..=0xc9 => {
                let n = self.length(1 << (m - 0xc7))?;
                Head::Ext(n as u32)
            }
            0xca => Head::Float(f32_to_f64_115(be(self.fixed(4)?) as u32)),
            0xcb => Head::Float(f64::from_bits(be(self.fixed(8)?))),
            0xcc..=0xcf => Head::UInt(be(self.fixed(1 << (m - 0xcc))?)),
            0xd0 => Head::Int(i64::from(self.fixed(1)?[0] as i8)),
            0xd1 => Head::Int(i64::from(be(self.fixed(2)?) as u16 as i16)),
            0xd2 => Head::Int(i64::from(be(self.fixed(4)?) as u32 as i32)),
            0xd3 => Head::Int(be(self.fixed(8)?) as i64),
            0xd4..=0xd8 => Head::Ext(1u32 << (m - 0xd4)),
            0xd9..=0xdb => {
                let n = self.length(1 << (m - 0xd9))?;
                Head::Str(self.data(n)?)
            }
            0xdc | 0xdd => Head::Array(self.length(2 << (m - 0xdc))? as u32),
            0xde | 0xdf => Head::Map(self.length(2 << (m - 0xde))? as u32),
            0xe0..=0xff => Head::Int(i64::from(m as i8)),
        })
    }

    /// `IgnoredAny`: consume one value whatever it holds.
    pub(crate) fn skip(&mut self) -> Result<(), ReadError> {
        let mut remaining = 1u128;
        while remaining > 0 {
            remaining -= 1;
            match self.head()? {
                Head::Array(n) => remaining += u128::from(n),
                Head::Map(n) => remaining += u128::from(n) * 2,
                Head::Ext(len) => {
                    self.fixed(1)?;
                    self.data(len as usize)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub(crate) fn schema(&mut self) -> Result<Hip3Schema, ReadError> {
        match self.head()? {
            Head::Map(n) => self.schema_map(n),
            Head::Array(n) => {
                let (schema, taken) = self.schema_seq(n)?;
                if taken < n {
                    return Err(ReadError::LengthMismatch(taken));
                }
                Ok(schema)
            }
            other => Err(invalid_type(&other, SCHEMA)),
        }
    }

    pub(crate) fn schema_seq(&mut self, n: u32) -> Result<(Hip3Schema, u32), ReadError> {
        let missing = |i: u32| invalid_length(i as usize, SCHEMA_LEN);
        if n < 1 {
            return Err(missing(0));
        }
        let name = self.string()?;
        if n < 2 {
            return Err(missing(1));
        }
        let full_name = self.string()?;
        if n < 3 {
            return Err(missing(2));
        }
        let deployer = self.address()?;
        if n < 4 {
            return Err(missing(3));
        }
        let oracle_updater = self.option_address()?;
        if n < 5 {
            return Err(missing(4));
        }
        let fee_recipient = self.option_address()?;
        let asset_to_oi_cap = if n > 5 { self.oi_caps()? } else { BTreeMap::new() };
        let sub_deployers = if n > 6 { self.sub_deployers()? } else { SubDeployers::default() };
        let schema = Hip3Schema {
            name,
            full_name,
            deployer,
            oracle_updater,
            fee_recipient,
            asset_to_oi_cap,
            sub_deployers,
        };
        Ok((schema, n.min(7)))
    }

    pub(crate) fn field(&mut self) -> Result<Hip3SchemaField, ReadError> {
        let head = self.head()?;
        Ok(match head {
            Head::Str(b) | Head::Bin(b) => Hip3SchemaField::from_name(b),
            Head::UInt(i) => match i {
                0 => Hip3SchemaField::Name,
                1 => Hip3SchemaField::FullName,
                2 => Hip3SchemaField::Deployer,
                3 => Hip3SchemaField::OracleUpdater,
                4 => Hip3SchemaField::FeeRecipient,
                5 => Hip3SchemaField::AssetToOiCap,
                6 => Hip3SchemaField::SubDeployers,
                _ => Hip3SchemaField::Ignored,
            },
            other => return Err(invalid_type(&other, "field identifier")),
        })
    }

    pub(crate) fn schema_map(&mut self, n: u32) -> Result<Hip3Schema, ReadError> {
        let mut name = None;
        let mut full_name = None;
        let mut deployer = None;
        let mut oracle_updater = None;
        let mut fee_recipient = None;
        let mut asset_to_oi_cap = None;
        let mut sub_deployers = None;
        fn once<T>(slot: &Option<T>, name: &str) -> Result<(), ReadError> {
            match slot {
                Some(_) => Err(syntax(format!("duplicate field `{name}`"))),
                None => Ok(()),
            }
        }
        for _ in 0..n {
            match self.field()? {
                Hip3SchemaField::Name => {
                    once(&name, "name")?;
                    name = Some(self.string()?);
                }
                Hip3SchemaField::FullName => {
                    once(&full_name, "full_name")?;
                    full_name = Some(self.string()?);
                }
                Hip3SchemaField::Deployer => {
                    once(&deployer, "deployer")?;
                    deployer = Some(self.address()?);
                }
                Hip3SchemaField::OracleUpdater => {
                    once(&oracle_updater, "oracle_updater")?;
                    oracle_updater = Some(self.option_address()?);
                }
                Hip3SchemaField::FeeRecipient => {
                    once(&fee_recipient, "fee_recipient")?;
                    fee_recipient = Some(self.option_address()?);
                }
                Hip3SchemaField::AssetToOiCap => {
                    once(&asset_to_oi_cap, "asset_to_oi_cap")?;
                    asset_to_oi_cap = Some(self.oi_caps()?);
                }
                Hip3SchemaField::SubDeployers => {
                    once(&sub_deployers, "sub_deployers")?;
                    sub_deployers = Some(self.sub_deployers()?);
                }
                Hip3SchemaField::Ignored => self.skip()?,
            }
        }
        let required = |name: &str| syntax(format!("missing field `{name}`"));
        Ok(Hip3Schema {
            name: name.ok_or_else(|| required("name"))?,
            full_name: full_name.ok_or_else(|| required("full_name"))?,
            deployer: deployer.ok_or_else(|| required("deployer"))?,
            oracle_updater: oracle_updater.flatten(),
            fee_recipient: fee_recipient.flatten(),
            asset_to_oi_cap: asset_to_oi_cap.unwrap_or_default(),
            sub_deployers: sub_deployers.unwrap_or_default(),
        })
    }

    pub(crate) fn string(&mut self) -> Result<String, ReadError> {
        match self.head()? {
            Head::Str(b) => utf8(b),
            Head::Bin(b) => String::from_utf8(b.to_vec())
                .map_err(|_| syntax(format!("invalid value: byte array, expected {STRING}"))),
            other => Err(invalid_type(&other, STRING)),
        }
    }

    pub(crate) fn address(&mut self) -> Result<Address, ReadError> {
        let head = self.head()?;
        self.address_from(head)
    }

    pub(crate) fn address_from(&mut self, head: Head<'a>) -> Result<Address, ReadError> {
        let bytes: Vec<u8> = match head {
            Head::Str(b) => {
                let text = utf8_str(b)?;
                let digits = text.strip_prefix("0x").unwrap_or(text);
                if digits.len() != 40 {
                    return Err(invalid_length(digits.len(), ADDRESS));
                }
                let offset = text.len() - digits.len();
                let mut out = Vec::with_capacity(20);
                for (i, pair) in digits.as_bytes().chunks(2).enumerate() {
                    let mut byte = 0u8;
                    for (j, &c) in pair.iter().enumerate() {
                        let nibble = (c as char).to_digit(16).ok_or_else(|| {
                            syntax(format!(
                                "invalid hex character: {}, at {}",
                                c as char,
                                offset + 2 * i + j
                            ))
                        })?;
                        byte = byte << 4 | nibble as u8;
                    }
                    out.push(byte);
                }
                out
            }
            Head::Bin(b) => b.to_vec(),
            Head::Array(n) => {
                let mut out = Vec::with_capacity((n as usize).min(64));
                for _ in 0..n {
                    out.push(self.plain_u8()?);
                }
                out
            }
            // `User(Address)` is a newtype struct, so #115 enters `Ext` as
            // `(i8, &[u8])`: read 1-byte signed ext type (`fixed(1)`), reject
            // negative types immediately without consuming payload bytes, or
            // read `len` payload bytes (`data(len)`) and reject the byte slice.
            Head::Ext(len) => {
                let ty = self.fixed(1)?[0] as i8;
                if ty < 0 {
                    return Err(syntax(format!("invalid value: integer `{ty}`, expected u8")));
                }
                let _ = self.data(len as usize)?;
                return Err(syntax("invalid type: byte array, expected u8".into()));
            }
            other => return Err(invalid_type(&other, ADDRESS)),
        };
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| invalid_length(bytes.len(), ADDRESS))
    }

    pub(crate) fn option_address(&mut self) -> Result<Option<Address>, ReadError> {
        match self.head()? {
            Head::Nil => Ok(None),
            other => self.address_from(other).map(Some),
        }
    }

    /// Generic `L1Map<K, V>` visitor: a sequence of 2-tuples or a map. Keys
    /// are sorted and a repeated key rejects the map after its value is read.
    pub(crate) fn l1map<K: Ord, V>(
        &mut self,
        key_bin_expect: &str,
        mut key: impl FnMut(&mut Self) -> Result<K, ReadError>,
        mut value: impl FnMut(&mut Self) -> Result<V, ReadError>,
    ) -> Result<BTreeMap<K, V>, ReadError> {
        let mut out = BTreeMap::new();
        let put = |out: &mut BTreeMap<K, V>, k: K, v: V| {
            if out.insert(k, v).is_some() {
                Err(syntax("duplicate key".into()))
            } else {
                Ok(())
            }
        };
        match self.head()? {
            Head::Map(n) => {
                for _ in 0..n {
                    let k = key(self)?;
                    let v = value(self)?;
                    put(&mut out, k, v)?;
                }
            }
            Head::Array(n) => {
                for _ in 0..n {
                    match self.head()? {
                        Head::Array(m) => {
                            if m < 1 {
                                return Err(invalid_length(0, TUPLE));
                            }
                            let k = key(self)?;
                            if m < 2 {
                                return Err(invalid_length(1, TUPLE));
                            }
                            let v = value(self)?;
                            if m > 2 {
                                return Err(ReadError::LengthMismatch(2));
                            }
                            put(&mut out, k, v)?;
                        }
                        Head::Bin(b) => {
                            if let Some(&first) = b.first() {
                                return Err(invalid_type(
                                    &Head::UInt(u64::from(first)),
                                    key_bin_expect,
                                ));
                            }
                            return Err(invalid_length(0, TUPLE));
                        }
                        other => return Err(invalid_type(&other, TUPLE)),
                    }
                }
            }
            // A byte array is offered as a sequence of its bytes.
            Head::Bin(b) => {
                if let Some(&first) = b.first() {
                    return Err(invalid_type(&Head::UInt(u64::from(first)), TUPLE));
                }
            }
            other => return Err(invalid_type(&other, L1MAP)),
        }
        Ok(out)
    }

    pub(crate) fn oi_caps(&mut self) -> Result<BTreeMap<u64, u64>, ReadError> {
        self.l1map(PERP, Self::asset_key, Self::ntl)
    }

    pub(crate) fn asset_key(&mut self) -> Result<u64, ReadError> {
        self.plain_usize()
    }

    pub(crate) fn ntl(&mut self) -> Result<u64, ReadError> {
        match self.head()? {
            Head::UInt(v) => Ok(v),
            Head::Int(v) if v >= 0 => Ok(v as u64),
            Head::Int(v) => Err(syntax(format!("invalid value {v} for NtlPriv when visiting i64"))),
            Head::Array(0) => Err(invalid_length(0, NTL)),
            // `NtlPriv` is a 2-slot sequence `(u64, PhantomData)`: slot 0 is a
            // direct `u64`, slot 1 (when present) is ignored via `IgnoredAny`,
            // and lengths > 2 return `LengthMismatch(2)`.
            Head::Array(n) => {
                let v = self.plain_u64()?;
                if n >= 2 {
                    self.skip()?;
                }
                if n > 2 {
                    return Err(ReadError::LengthMismatch(2));
                }
                Ok(v)
            }
            other => Err(invalid_type(&other, NTL)),
        }
    }

    pub(crate) fn sub_deployers(&mut self) -> Result<SubDeployers, ReadError> {
        let permissions = self.l1map(SUB_DEPLOYER_ACTION, Self::action, Self::address_set)?;
        Ok(SubDeployers { permissions })
    }

    fn outer_action_variant(&mut self) -> Result<Option<Hip3DeployAction>, ReadError> {
        let unknown = |name: &[u8]| {
            let expected: Vec<String> = OUTER.iter().map(|n| format!("`{n}`")).collect();
            syntax(format!(
                "unknown variant `{}`, expected one of {}",
                String::from_utf8_lossy(name),
                expected.join(", ")
            ))
        };
        let match_name = |name: &[u8]| {
            if name == b"hip3Star" {
                return Ok(None);
            }
            let alias = if name == b"setFeeScale" {
                b"setDeployerFees".as_slice()
            } else {
                name
            };
            Hip3DeployAction::ALL
                .into_iter()
                .find(|a| !a.is_hip3_star() && a.wire_name().as_bytes() == alias)
                .map(Some)
                .ok_or_else(|| unknown(name))
        };
        match self.head()? {
            Head::Str(b) => {
                let _ = utf8_str(b)?;
                match_name(b)
            }
            Head::Bin(b) => match_name(b),
            Head::UInt(v @ 0..=14) => Ok(Some(Hip3DeployAction::ALL[(v as usize) + 8])),
            Head::UInt(15) => Ok(None),
            Head::UInt(v) => Err(syntax(format!(
                "invalid value: integer `{v}`, expected variant index 0 <= i < 16"
            ))),
            other => Err(invalid_type(&other, "variant identifier")),
        }
    }

    pub(crate) fn action(&mut self) -> Result<Hip3DeployAction, ReadError> {
        let start = self.pos;
        if let Head::Map(n) = self.head()? {
            if n != 1 {
                return Err(ReadError::LengthMismatch(n));
            }
            return match self.outer_action_variant()? {
                Some(action) => {
                    let m = self.marker()?;
                    if m == 0xc0 {
                        Ok(action)
                    } else {
                        Err(mismatch(m))
                    }
                }
                None => {
                    let idx = self.unit_enum(&STAR)?;
                    Ok(Hip3DeployAction::ALL[usize::from(idx)])
                }
            };
        }
        self.pos = start;
        match self.outer_action_variant()? {
            Some(action) => Ok(action),
            None => Err(syntax(
                "invalid type: unit variant, expected newtype variant".into(),
            )),
        }
    }

    pub(crate) fn address_set(&mut self) -> Result<BTreeSet<Address>, ReadError> {
        match self.head()? {
            Head::Array(n) => (0..n).map(|_| self.address()).collect(),
            Head::Bin(b) => {
                if let Some(&first) = b.first() {
                    return Err(invalid_type(&Head::UInt(u64::from(first)), USER));
                }
                Ok(BTreeSet::new())
            }
            other => Err(invalid_type(&other, "a sequence")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_map32_high_bit_length_returns_eof_instead_of_overflowing() {
        // 4-entry fixmap containing valid name, full_name, deployer, and an
        // unknown field `"x"` whose value is a truncated Map32 header with
        // n = 0x8000_0000 (where `2 * n` overflows u32).
        let mut bytes = Vec::new();
        bytes.push(0x84);
        // "name": "a"
        bytes.extend_from_slice(&[0xa4, b'n', b'a', b'm', b'e', 0xa1, b'a']);
        // "full_name": "b"
        bytes.extend_from_slice(&[0xa9, b'f', b'u', b'l', b'l', b'_', b'n', b'a', b'm', b'e', 0xa1, b'b']);
        // "deployer": bin8(20 zeros)
        bytes.extend_from_slice(&[0xa8, b'd', b'e', b'p', b'l', b'o', b'y', b'e', b'r', 0xc4, 20]);
        bytes.extend_from_slice(&[0u8; 20]);
        // "x": map32(0x8000_0000) followed immediately by EOF
        bytes.extend_from_slice(&[0xa1, b'x', 0xdf, 0x80, 0x00, 0x00, 0x00]);

        let got = read_hip3_schema(&bytes);
        assert_eq!(got.result, Err(ReadError::InvalidMarkerRead));
        assert_eq!(got.consumed, bytes.len());
    }

    #[test]
    fn skip_deeply_nested_ignored_field_does_not_overflow_stack() {
        let mut bytes = Vec::with_capacity(200_100);
        bytes.push(0x84);
        bytes.extend_from_slice(&[0xa4, b'n', b'a', b'm', b'e', 0xa1, b'a']);
        bytes.extend_from_slice(&[
            0xa9, b'f', b'u', b'l', b'l', b'_', b'n', b'a', b'm', b'e', 0xa1, b'b',
        ]);
        bytes.extend_from_slice(&[0xa8, b'd', b'e', b'p', b'l', b'o', b'y', b'e', b'r', 0xc4, 20]);
        bytes.extend_from_slice(&[0u8; 20]);
        bytes.extend_from_slice(&[0xa1, b'x']);
        bytes.resize(bytes.len() + 200_000, 0x91);
        bytes.push(0xc0);

        let got = read_hip3_schema(&bytes);
        assert!(got.result.is_ok(), "unexpected error: {:?}", got.result);
        assert_eq!(got.consumed, bytes.len());
    }

    #[test]
    fn exhaustive_256_marker_sweep_never_returns_unmodeled_in_schema_reader() {
        let mut base = Vec::new();
        base.push(0x97);
        base.extend_from_slice(&[0xa1, b'a', 0xa1, b'b', 0xc4, 20]);
        base.extend_from_slice(&[0x11; 20]);
        base.extend_from_slice(&[0xc0, 0xc0]);
        for m in 0u8..=255 {
            let mut probe = Vec::with_capacity(21);
            probe.push(m);
            probe.extend_from_slice(&[0u8; 20]);

            // Direct envelope
            assert!(!matches!(
                read_hip3_schema(&probe).result,
                Err(ReadError::Unmodeled(_))
            ));
            // Action key & address set inside sub_deployers
            let mut with_act = base.clone();
            with_act.push(0x90); // empty asset_to_oi_cap
            with_act.extend_from_slice(&[0x91, 0x92]);
            with_act.extend_from_slice(&probe);
            with_act.push(0x90);
            assert!(!matches!(
                read_hip3_schema(&with_act).result,
                Err(ReadError::Unmodeled(_))
            ));
            let mut with_addrset = base.clone();
            with_addrset.push(0x90);
            with_addrset.extend_from_slice(&[0x91, 0x92, 0xa9]);
            with_addrset.extend_from_slice(b"setOracle");
            with_addrset.extend_from_slice(&probe);
            assert!(!matches!(
                read_hip3_schema(&with_addrset).result,
                Err(ReadError::Unmodeled(_))
            ));
        }
    }
}
