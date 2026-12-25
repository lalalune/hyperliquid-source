//! Reload of one per-DEX `Main` / `Hip3` record from MessagePack, as the node
//! #115 rmp-serde reader `0x17b9270` (FDE `[0x17b9270, 0x17b9505)`) does it,
//! with the struct-variant visitors `0x1c31270` (`Hip3`, FDE
//! `[0x1c31270, 0x1c34292)`) and `0x1a568d0` (`Main`, FDE
//! `[0x1a568d0, 0x1a5901f)`) it calls.
//!
//! Established by running that reader and every function it reaches from the
//! pinned binary in the offline interpreter (packet
//! `research/work-items/RE-007-i3920-dex-metadata-reader`, `oracle.tsv`),
//! supplemented by static disassembly of `0x3423120` (FDE
//! `[0x3423120, 0x34233b4)`, jump table `0x77b6c8`, `.rodata` sign masks
//! `0x456510`/`0x4559c0`/`0x450180`) for `f32`/32-bit integer-to-`f64`
//! conversions and the `visit_f32` `cvtss2sd` rejection stubs. The model
//! returns the decoded record or the error the reader returns, and the number
//! of input bytes consumed before it returned. The `schema` record is read by
//! [`crate::schema_reader`].
//!
//! All 256 MessagePack markers (`0x00..=0xff`) and all reachable visitor paths
//! are modeled; malformed or unknown wire inputs fail closed with the exact
//! node #115 [`ReadError`] rather than [`ReadError::Unmodeled`].

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    schema::{Hip3ApprovedUserState, Hip3Limits, Hip3Schema, Hip3StarState, RecentOiBucketGuard},
    schema_reader::{
        invalid_length, invalid_type, mismatch, syntax, utf8_str, Head, ReadError, Reader, L1MAP,
        NTLI, PERP, SCHEMA_LEN, TUPLE, USER,
    },
    Address,
};

/// A date and time as #115 holds it after parsing: proleptic Gregorian year,
/// day of the year (1-based), seconds of the day and nanoseconds (a leap
/// second is `59` seconds plus `1_000_000_000` nanoseconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub year: i32,
    pub ordinal: u16,
    pub secs: u32,
    pub nanos: u32,
}

/// `1970-01-01T00:00:00`, the value of an absent `deploy_time`.
pub const EPOCH: Stamp = Stamp {
    year: 1970,
    ordinal: 1,
    secs: 0,
    nanos: 0,
};

/// The `state` record as it is reloaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateRead {
    pub last_settlement_time: Stamp,
    pub deploy_time: Stamp,
    pub n_reserve_deployments_used: u64,
    /// Variant index: 0 `Na`, 1 `UserDisabled`, 2 `ValidatorDisabled`, 3 `m`.
    pub disabled_state: u8,
    pub m: bool,
}

/// Deployer growth mode of a `df` entry, by wire name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GrowthMode {
    Enabled = 0,
    Disabled = 1,
    Blocked = 2,
}

/// One `df` value: fee scale `fs`, growth mode `gm`, optional time `lct`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DeployerFeeState {
    pub fs: f64,
    pub gm: GrowthMode,
    pub lct: Option<Stamp>,
}

/// A reloaded per-DEX record.
#[derive(Clone, Debug, PartialEq)]
pub enum MetadataRead {
    Main {
        asset_to_recent_oi: BTreeMap<u64, i64>,
        override_max_oi_per_second: BTreeMap<u64, u64>,
        reset_recent_oi_bucket_guard: RecentOiBucketGuard,
        assets_at_open_interest_cap: BTreeSet<u64>,
    },
    Hip3 {
        limits: Hip3Limits,
        schema: Box<Hip3Schema>,
        state: StateRead,
        /// `hip3_backstop_liquidator_state.user_to_deposit` in input order.
        backstop: Vec<(Address, u64)>,
        ss: Option<Hip3StarState>,
        /// `df` in input order.
        df: Vec<(u64, DeployerFeeState)>,
    },
}

/// Result of one reload and the number of input bytes consumed.
#[derive(Clone, Debug, PartialEq)]
pub struct Read {
    pub result: Result<MetadataRead, ReadError>,
    pub consumed: usize,
}

/// Reads one `MainOrHip3` value from the front of `input`.
pub fn read_dex_metadata(input: &[u8]) -> Read {
    let mut rd = Reader { buf: input, pos: 0 };
    let result = rd.metadata();
    Read {
        result,
        consumed: rd.pos,
    }
}

/// Reads the whole of one `df` value, the payload of [`crate::schema::DexMetadata`].
pub(crate) fn read_fee_states(input: &[u8]) -> Option<Vec<(u64, DeployerFeeState)>> {
    let mut rd = Reader { buf: input, pos: 0 };
    let states = rd.fee_states().ok()?;
    (rd.pos == input.len()).then_some(states)
}

const HIP3: &str = "struct variant MainOrHip3::Hip3";
const MAIN: &str = "struct variant MainOrHip3::Main";
const LIMITS: &str = "struct Hip3Limits";
const STATE: &str = "struct Hip3State";
const BACKSTOP: &str = "struct Hip3BackstopLiquidatorState";
const STAR: &str = "struct Hip3StarState";
const APPROVED: &str = "struct Hip3ApprovedUserState";
const FEE_STATE: &str = "struct Hip3DeployerFeeState";
const FEE: &str = "struct Hip3DeployerFee";
const GUARD: &str = "struct BucketGuard";
const SEQ_MAP: &str = "a sequenced map";
const TIME: &str = "a formatted date and time string";
const DISABLED: [&str; 4] = ["Na", "UserDisabled", "ValidatorDisabled", "m"];
const GROWTH: [&str; 3] = ["enabled", "disabled", "blocked"];

/// How a field behaves when it is absent: in a sequence only `Default` may be
/// missing; in a map `Default` and `Option` may be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Req {
    Required,
    Default,
    Option,
}

/// A struct read either from an array (`Seq`) or from a map (`Map`).
enum Form {
    Seq(u32),
    Map(u32),
}

/// Integer field types and their expectation text.
#[derive(Clone, Copy)]
enum Int {
    U8,
    U64,
    Usize,
    NonZero,
}

impl Int {
    const fn text(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::U64 => "u64",
            Self::Usize => "usize",
            Self::NonZero => "a nonzero u64",
        }
    }
}

fn with_len(name: &str, n: usize) -> String {
    format!("{name} with {n} element{}", if n == 1 { "" } else { "s" })
}

fn unknown_variant(name: &[u8], list: &[&str]) -> ReadError {
    let expected = if list.len() == 2 {
        format!("`{}` or `{}`", list[0], list[1])
    } else {
        let quoted: Vec<String> = list.iter().map(|n| format!("`{n}`")).collect();
        format!("one of {}", quoted.join(", "))
    };
    syntax(format!(
        "unknown variant `{}`, expected {expected}",
        String::from_utf8_lossy(name)
    ))
}

fn variant_index(v: u64, n: usize) -> ReadError {
    syntax(format!(
        "invalid value: integer `{v}`, expected variant index 0 <= i < {n}"
    ))
}

impl<'a> Reader<'a> {
    fn metadata(&mut self) -> Result<MetadataRead, ReadError> {
        let start = self.pos;
        let m = self.marker()?;
        let len = match m {
            0x80..=0x8f => Some(usize::from(m & 0x0f)),
            0xde | 0xdf => Some(self.length(2 << (m - 0xde))?),
            _ => None,
        };
        let Some(len) = len else {
            // Not a map: a bare variant identifier (name, bytes or index),
            // which names a unit variant where #115 `0x17b943d`/`0x17b94be`
            // both call `0x18beea0` (unit variant, expected struct variant).
            self.pos = start;
            return Err(match self.variant()? {
                Ok(_) => syntax("invalid type: unit variant, expected struct variant".into()),
                Err(e) => e,
            });
        };
        if len != 1 {
            return Err(ReadError::LengthMismatch(len as u32));
        }
        match self.variant()? {
            Ok(0) => self.main(),
            Ok(_) => self.hip3(),
            Err(e) => Err(e),
        }
    }

    /// The variant identifier (`0x1b51f00`, FDE `[0x1b51f00, 0x1b525e9)`):
    /// `Ok(Ok(index))`, `Ok(Err(e))` for a rejected identifier, `Err` for a
    /// read failure.
    fn variant(&mut self) -> Result<Result<usize, ReadError>, ReadError> {
        let head = self.head()?;
        Ok(match head {
            Head::Str(b) => {
                utf8_str(b)?;
                match b {
                    b"Main" => Ok(0),
                    b"Hip3" => Ok(1),
                    _ => Err(unknown_variant(b, &["Main", "Hip3"])),
                }
            }
            Head::Bin(b) => match b {
                b"Main" => Ok(0),
                b"Hip3" => Ok(1),
                _ => Err(unknown_variant(b, &["Main", "Hip3"])),
            },
            Head::UInt(v @ (0 | 1)) => Ok(v as usize),
            Head::UInt(v) => Err(variant_index(v, 2)),
            other => Err(invalid_type(&other, "variant identifier")),
        })
    }

    /// Opens a struct; a byte array is offered as a sequence of its bytes and
    /// returned to the caller as `Err(Ok(bytes))`.
    fn open(&mut self, expect: &str) -> Result<Result<Form, &'a [u8]>, ReadError> {
        let head = self.head()?;
        Ok(match head {
            Head::Array(n) => Ok(Form::Seq(n)),
            Head::Map(n) => Ok(Form::Map(n)),
            Head::Bin([]) => Ok(Form::Seq(0)),
            Head::Bin(b) => Err(b),
            other => return Err(invalid_type(&other, expect)),
        })
    }

    /// The serde-derived struct visitor over the fields in `spec`. `put` reads
    /// field `i`; absent fields are left to the caller's defaults.
    fn fields(
        &mut self,
        form: Form,
        name: &str,
        spec: &[(&str, Req)],
        mut put: impl FnMut(&mut Self, usize) -> Result<(), ReadError>,
    ) -> Result<(), ReadError> {
        match form {
            Form::Seq(n) => {
                for (i, &(_, req)) in spec.iter().enumerate() {
                    if i as u32 >= n {
                        if req != Req::Default {
                            return Err(invalid_length(i, &with_len(name, spec.len())));
                        }
                        continue;
                    }
                    put(self, i)?;
                }
                if n as usize > spec.len() {
                    return Err(ReadError::LengthMismatch(spec.len() as u32));
                }
            }
            Form::Map(n) => {
                let mut seen = vec![false; spec.len()];
                for _ in 0..n {
                    let index = match self.head()? {
                        Head::Str(b) | Head::Bin(b) => {
                            spec.iter().position(|(f, _)| f.as_bytes() == b)
                        }
                        Head::UInt(i) => (i < spec.len() as u64).then_some(i as usize),
                        other => return Err(invalid_type(&other, "field identifier")),
                    };
                    match index {
                        Some(i) if seen[i] => {
                            return Err(syntax(format!("duplicate field `{}`", spec[i].0)))
                        }
                        Some(i) => {
                            seen[i] = true;
                            put(self, i)?;
                        }
                        None => self.skip()?,
                    }
                }
                if let Some(i) = (0..spec.len()).find(|&i| !seen[i] && spec[i].1 == Req::Required) {
                    return Err(syntax(format!("missing field `{}`", spec[i].0)));
                }
            }
        }
        Ok(())
    }

    // -- Hip3 ------------------------------------------------------------------
    fn hip3(&mut self) -> Result<MetadataRead, ReadError> {
        let form = match self.open(HIP3)? {
            Ok(form) => form,
            Err(b) => return Err(invalid_type(&Head::UInt(u64::from(b[0])), LIMITS)),
        };
        let (mut limits, mut schema, mut state, mut backstop, mut ss, mut df) =
            (None, None, None, None, None, None);
        let spec = [
            ("limits", Req::Required),
            ("schema", Req::Required),
            ("state", Req::Required),
            ("hip3_backstop_liquidator_state", Req::Default),
            ("ss", Req::Default),
            ("df", Req::Default),
        ];
        self.fields(form, HIP3, &spec, |rd, i| {
            match i {
                0 => limits = Some(rd.limits()?),
                1 => schema = Some(rd.boxed_schema()?),
                2 => state = Some(rd.state()?),
                3 => backstop = Some(rd.backstop()?),
                4 => ss = Some(rd.star_state()?),
                _ => df = Some(rd.fee_states()?),
            }
            Ok(())
        })?;
        Ok(MetadataRead::Hip3 {
            limits: limits.ok_or_else(|| syntax("missing field `limits`".into()))?,
            schema: Box::new(schema.ok_or_else(|| syntax("missing field `schema`".into()))?),
            state: state.ok_or_else(|| syntax("missing field `state`".into()))?,
            backstop: backstop.unwrap_or_default(),
            ss: ss.flatten(),
            df: df.unwrap_or_default(),
        })
    }

    fn limits(&mut self) -> Result<Hip3Limits, ReadError> {
        const NAMES: [&str; 6] = [
            "total_oi_cap2",
            "oi_sz_cap_per_perp",
            "max_transfer_ntl2",
            "max_under_initial_margin_transfer_ntl2",
            "daily_px_range",
            "max_n_users_with_positions",
        ];
        const KINDS: [Int; 6] = [
            Int::U64,
            Int::U64,
            Int::U64,
            Int::U64,
            Int::NonZero,
            Int::Usize,
        ];
        let form = match self.open(LIMITS)? {
            Ok(form) => form,
            // A non-empty `bin` payload is offered as a `BytesSeq` of `u8`
            // elements; trailing bytes beyond index 5 are silently ignored.
            Err(b) => {
                if b.len() < 5 {
                    return Err(invalid_length(b.len(), &with_len(LIMITS, 6)));
                }
                let daily_px_range = std::num::NonZeroU64::new(u64::from(b[4])).ok_or_else(|| {
                    syntax(format!(
                        "invalid value: integer `0`, expected {}",
                        Int::NonZero.text()
                    ))
                })?;
                if b.len() < 6 {
                    return Err(invalid_length(5, &with_len(LIMITS, 6)));
                }
                return Ok(Hip3Limits {
                    total_oi_cap2: u64::from(b[0]),
                    oi_sz_cap_per_perp: u64::from(b[1]),
                    max_transfer_ntl2: u64::from(b[2]),
                    max_under_initial_margin_transfer_ntl2: u64::from(b[3]),
                    daily_px_range,
                    max_n_users_with_positions: u64::from(b[5]),
                });
            }
        };
        let mut v = [None; 6];
        let spec = NAMES.map(|n| (n, Req::Required));
        self.fields(form, LIMITS, &spec, |rd, i| {
            v[i] = Some(rd.uint(KINDS[i])?);
            Ok(())
        })?;
        let get = |i: usize| v[i].ok_or_else(|| syntax(format!("missing field `{}`", NAMES[i])));
        Ok(Hip3Limits {
            total_oi_cap2: get(0)?,
            oi_sz_cap_per_perp: get(1)?,
            max_transfer_ntl2: get(2)?,
            max_under_initial_margin_transfer_ntl2: get(3)?,
            daily_px_range: std::num::NonZeroU64::new(get(4)?).ok_or_else(|| {
                syntax(format!(
                    "invalid value: integer `0`, expected {}",
                    Int::NonZero.text()
                ))
            })?,
            max_n_users_with_positions: get(5)?,
        })
    }

    fn boxed_schema(&mut self) -> Result<Hip3Schema, ReadError> {
        let start = self.pos;
        if let Head::Bin(b) = self.head()? {
            if let Some(&first) = b.first() {
                return Err(invalid_type(&Head::UInt(u64::from(first)), "a string"));
            }
            return Err(invalid_length(0, SCHEMA_LEN));
        }
        self.pos = start;
        self.schema()
    }

    fn state(&mut self) -> Result<StateRead, ReadError> {
        let form = match self.open(STATE)? {
            Ok(form) => form,
            Err(b) => {
                return Err(invalid_type(
                    &Head::UInt(u64::from(b[0])),
                    "tuple struct Time",
                ))
            }
        };
        let (mut lst, mut dt, mut n, mut ds, mut m) = (None, None, None, None, None);
        let spec = [
            ("last_settlement_time", Req::Required),
            ("deploy_time", Req::Default),
            ("n_reserve_deployments_used", Req::Default),
            ("disabled_state", Req::Default),
            ("m", Req::Default),
        ];
        self.fields(form, STATE, &spec, |rd, i| {
            match i {
                0 => lst = Some(rd.time()?),
                1 => dt = Some(rd.time()?),
                2 => n = Some(rd.uint(Int::Usize)?),
                3 => ds = Some(rd.unit_enum(&DISABLED)?),
                _ => m = Some(rd.boolean()?),
            }
            Ok(())
        })?;
        Ok(StateRead {
            last_settlement_time: lst
                .ok_or_else(|| syntax("missing field `last_settlement_time`".into()))?,
            deploy_time: dt.unwrap_or(EPOCH),
            n_reserve_deployments_used: n.unwrap_or(0),
            disabled_state: ds.unwrap_or(0),
            m: m.unwrap_or(false),
        })
    }

    fn backstop(&mut self) -> Result<Vec<(Address, u64)>, ReadError> {
        let form = match self.open(BACKSTOP)? {
            Ok(form) => form,
            Err(b) => return Err(invalid_type(&Head::UInt(u64::from(b[0])), SEQ_MAP)),
        };
        let mut users = None;
        self.fields(
            form,
            BACKSTOP,
            &[("user_to_deposit", Req::Required)],
            |rd, _| {
                users = Some(rd.pair_map(USER, Self::address, Self::ntl)?);
                Ok(())
            },
        )?;
        users.ok_or_else(|| syntax("missing field `user_to_deposit`".into()))
    }

    fn star_state(&mut self) -> Result<Option<Hip3StarState>, ReadError> {
        let start = self.pos;
        if let Head::Nil = self.head()? {
            return Ok(None);
        }
        self.pos = start;
        let form = match self.open(STAR)? {
            Ok(form) => form,
            Err(b) => return Err(invalid_type(&Head::UInt(u64::from(b[0])), L1MAP)),
        };
        let (mut approved, mut mes) = (None, None);
        self.fields(
            form,
            STAR,
            &[("as", Req::Default), ("mes", Req::Default)],
            |rd, i| {
                if i == 0 {
                    approved = Some(rd.l1map(USER, Self::address, Self::approved)?);
                } else {
                    mes = Some(rd.l1map(PERP, |r| r.uint(Int::Usize), |r| r.uint(Int::Usize))?);
                }
                Ok(())
            },
        )?;
        Ok(Some(Hip3StarState {
            approved: approved.unwrap_or_default(),
            mes: mes.unwrap_or_default(),
        }))
    }

    fn approved(&mut self) -> Result<Option<Hip3ApprovedUserState>, ReadError> {
        let start = self.pos;
        if let Head::Nil = self.head()? {
            return Ok(None);
        }
        self.pos = start;
        let form = match self.open(APPROVED)? {
            Ok(form) => form,
            Err(b) => return Err(invalid_type(&Head::UInt(u64::from(b[0])), "a boolean")),
        };
        let (mut r, mut b) = (false, false);
        self.fields(
            form,
            APPROVED,
            &[("r", Req::Default), ("b", Req::Default)],
            |rd, i| {
                let v = rd.boolean()?;
                if i == 0 {
                    r = v;
                } else {
                    b = v;
                }
                Ok(())
            },
        )?;
        Ok(Some(Hip3ApprovedUserState { r, b }))
    }

    fn fee_states(&mut self) -> Result<Vec<(u64, DeployerFeeState)>, ReadError> {
        self.pair_map(PERP, |r| r.uint(Int::Usize), Self::fee_state)
    }

    fn fee_state(&mut self) -> Result<DeployerFeeState, ReadError> {
        let form = match self.open(FEE_STATE)? {
            Ok(form) => form,
            Err(b) => return Err(invalid_type(&Head::UInt(u64::from(b[0])), FEE)),
        };
        let (mut fee, mut lct) = (None, None);
        self.fields(
            form,
            FEE_STATE,
            &[("df", Req::Required), ("lct", Req::Option)],
            |rd, i| {
                if i == 0 {
                    fee = Some(rd.fee()?);
                } else {
                    lct = Some(rd.option_time()?);
                }
                Ok(())
            },
        )?;
        let (fs, gm) = fee.ok_or_else(|| syntax("missing field `df`".into()))?;
        Ok(DeployerFeeState {
            fs,
            gm,
            lct: lct.flatten(),
        })
    }

    fn fee(&mut self) -> Result<(f64, GrowthMode), ReadError> {
        let form = match self.open(FEE)? {
            Ok(form) => form,
            // Byte 0 is accepted by `fs: f64`; byte 1 is offered as `u8` to
            // `GrowthMode`'s `deserialize_enum`, which rejects integers from a
            // `BytesSeq` with `expected enum GrowthMode`.
            Err(b) => {
                if b.len() < 2 {
                    return Err(invalid_length(1, &with_len(FEE, 2)));
                }
                return Err(invalid_type(
                    &Head::UInt(u64::from(b[1])),
                    "enum GrowthMode",
                ));
            }
        };
        let (mut fs, mut gm) = (None, None);
        self.fields(
            form,
            FEE,
            &[("fs", Req::Required), ("gm", Req::Required)],
            |rd, i| {
                if i == 0 {
                    fs = Some(rd.float()?);
                } else {
                    gm = Some(match rd.unit_enum(&GROWTH)? {
                        0 => GrowthMode::Enabled,
                        1 => GrowthMode::Disabled,
                        _ => GrowthMode::Blocked,
                    });
                }
                Ok(())
            },
        )?;
        Ok((
            fs.ok_or_else(|| syntax("missing field `fs`".into()))?,
            gm.ok_or_else(|| syntax("missing field `gm`".into()))?,
        ))
    }

    // -- Main ------------------------------------------------------------------
    fn main(&mut self) -> Result<MetadataRead, ReadError> {
        let form = match self.open(MAIN)? {
            Ok(form) => form,
            Err(b) => return Err(invalid_type(&Head::UInt(u64::from(b[0])), L1MAP)),
        };
        let (mut recent, mut over, mut guard, mut set) = (None, None, None, None);
        let spec = [
            ("asset_to_recent_oi", Req::Required),
            ("override_max_oi_per_second", Req::Required),
            ("reset_recent_oi_bucket_guard", Req::Required),
            ("assets_at_open_interest_cap", Req::Required),
        ];
        self.fields(form, MAIN, &spec, |rd, i| {
            match i {
                0 => recent = Some(rd.l1map(PERP, |r| r.uint(Int::Usize), Self::ntli)?),
                1 => over = Some(rd.l1map(PERP, |r| r.uint(Int::Usize), Self::ntl)?),
                2 => guard = Some(rd.guard()?),
                _ => set = Some(rd.usize_set()?),
            }
            Ok(())
        })?;
        Ok(MetadataRead::Main {
            asset_to_recent_oi: recent
                .ok_or_else(|| syntax("missing field `asset_to_recent_oi`".into()))?,
            override_max_oi_per_second: over
                .ok_or_else(|| syntax("missing field `override_max_oi_per_second`".into()))?,
            reset_recent_oi_bucket_guard: guard
                .ok_or_else(|| syntax("missing field `reset_recent_oi_bucket_guard`".into()))?,
            assets_at_open_interest_cap: set
                .ok_or_else(|| syntax("missing field `assets_at_open_interest_cap`".into()))?,
        })
    }

    fn guard(&mut self) -> Result<RecentOiBucketGuard, ReadError> {
        let form = match self.open(GUARD)? {
            Ok(form) => form,
            // Non-empty `bin`: `BytesSeq` yields `u8` elements; trailing bytes
            // beyond index 1 are silently ignored.
            Err(b) => {
                if b.len() < 2 {
                    return Err(invalid_length(1, &with_len(GUARD, 2)));
                }
                if b[1] == 0 {
                    return Err(syntax(format!(
                        "invalid value: integer `0`, expected {}",
                        Int::NonZero.text()
                    )));
                }
                return Ok(RecentOiBucketGuard {
                    last_bucket: u64::from(b[0]),
                    bucket_millis: u64::from(b[1]),
                });
            }
        };
        let (mut last, mut millis) = (None, None);
        let spec = [
            ("last_bucket", Req::Required),
            ("bucket_millis", Req::Required),
        ];
        self.fields(form, GUARD, &spec, |rd, i| {
            if i == 0 {
                last = Some(rd.uint(Int::U64)?);
            } else {
                millis = Some(rd.uint(Int::NonZero)?);
            }
            Ok(())
        })?;
        Ok(RecentOiBucketGuard {
            last_bucket: last.ok_or_else(|| syntax("missing field `last_bucket`".into()))?,
            bucket_millis: millis.ok_or_else(|| syntax("missing field `bucket_millis`".into()))?,
        })
    }

    fn usize_set(&mut self) -> Result<BTreeSet<u64>, ReadError> {
        match self.head()? {
            Head::Array(n) => (0..n).map(|_| self.uint(Int::Usize)).collect(),
            Head::Bin(b) => {
                if let Some(&first) = b.first() {
                    return Err(invalid_type(&Head::UInt(u64::from(first)), PERP));
                }
                Ok(BTreeSet::new())
            }
            other => Err(invalid_type(&other, "a sequence")),
        }
    }

    // -- values ----------------------------------------------------------------
    /// Direct scalar marker check shared by `u8`/`u64`/`usize`/`NonZeroU64`,
    /// `i64`, `f64`, and `bool`: string, byte-array, array, map, ext, and
    /// reserved (`0xc1`) markers fail on the marker byte alone with
    /// [`ReadError::TypeMismatch`].
    fn check_scalar_marker(&mut self) -> Result<(), ReadError> {
        let start = self.pos;
        let m = self.marker()?;
        match m {
            0x00..=0x7f | 0xc0 | 0xc2 | 0xc3 | 0xca..=0xd3 | 0xe0..=0xff => {
                self.pos = start;
                Ok(())
            }
            _ => Err(mismatch(m)),
        }
    }

    /// An integer read directly: a string, byte array, array, map, ext, or
    /// reserved (`0xc1`) marker fails on the marker alone.
    fn uint(&mut self, kind: Int) -> Result<u64, ReadError> {
        self.check_scalar_marker()?;
        let v = match self.head()? {
            Head::UInt(v) => v,
            Head::Int(v) if v >= 0 => v as u64,
            Head::Int(v) => {
                return Err(syntax(format!(
                    "invalid value: integer `{v}`, expected {}",
                    kind.text()
                )))
            }
            other => return Err(invalid_type(&other, kind.text())),
        };
        if matches!(kind, Int::U8) && v > u64::from(u8::MAX) {
            return Err(syntax(format!(
                "invalid value: integer `{v}`, expected {}",
                kind.text()
            )));
        }
        if v == 0 && matches!(kind, Int::NonZero) {
            return Err(syntax(format!(
                "invalid value: integer `0`, expected {}",
                kind.text()
            )));
        }
        Ok(v)
    }

    /// A `u8` element read directly (for byte-sequence `Address` arrays).
    pub(crate) fn plain_u8(&mut self) -> Result<u8, ReadError> {
        self.uint(Int::U8).map(|v| v as u8)
    }

    /// A `u64` field read directly (the `NtlPriv` newtype's sequence form).
    pub(crate) fn plain_u64(&mut self) -> Result<u64, ReadError> {
        self.uint(Int::U64)
    }

    /// A `usize` field read directly (`Perp` keys and `usize` counters).
    pub(crate) fn plain_usize(&mut self) -> Result<u64, ReadError> {
        self.uint(Int::Usize)
    }

    /// An `i64` field read directly (the `NtliPriv` newtype's sequence form).
    fn plain_i64(&mut self) -> Result<i64, ReadError> {
        self.check_scalar_marker()?;
        match self.head()? {
            Head::UInt(v) if v <= i64::MAX as u64 => Ok(v as i64),
            Head::UInt(v) => Err(syntax(format!("invalid value: integer `{v}`, expected i64"))),
            Head::Int(v) => Ok(v),
            other => Err(invalid_type(&other, "i64")),
        }
    }

    /// `NtliPriv` (`Main::asset_to_recent_oi` value): signed integer or a
    /// 2-slot sequence `(i64, PhantomData)`.
    fn ntli(&mut self) -> Result<i64, ReadError> {
        match self.head()? {
            Head::UInt(v) if v <= i64::MAX as u64 => Ok(v as i64),
            Head::UInt(v) => Err(syntax(format!(
                "invalid value {v} for NtliPriv when visiting u64"
            ))),
            Head::Int(v) => Ok(v),
            Head::Array(0) => Err(invalid_length(0, NTLI)),
            Head::Array(n) => {
                let v = self.plain_i64()?;
                if n >= 2 {
                    self.skip()?;
                }
                if n > 2 {
                    return Err(ReadError::LengthMismatch(2));
                }
                Ok(v)
            }
            other => Err(invalid_type(&other, NTLI)),
        }
    }

    /// `f64` reader (`0x3423120`, FDE `[0x3423120, 0x34233b4)`, jump table
    /// `0x77b6c8`): accepts `f64`, `f32`, and all unsigned/signed integer
    /// markers; rejects `nil`/`bool` with `invalid type` and all container/str/
    /// bin/ext/reserved markers on the marker alone.
    fn float(&mut self) -> Result<f64, ReadError> {
        self.check_scalar_marker()?;
        match self.head()? {
            Head::Float(v) => Ok(v),
            Head::UInt(v) => Ok(v as f64),
            Head::Int(v) => Ok(v as f64),
            other => Err(invalid_type(&other, "f64")),
        }
    }

    fn boolean(&mut self) -> Result<bool, ReadError> {
        self.check_scalar_marker()?;
        match self.head()? {
            Head::Bool(b) => Ok(b),
            other => Err(invalid_type(&other, "a boolean")),
        }
    }

    fn unit_enum_ident(&mut self, names: &[&str]) -> Result<u8, ReadError> {
        match self.head()? {
            Head::Str(b) => {
                let _ = utf8_str(b)?;
                names
                    .iter()
                    .position(|n| n.as_bytes() == b)
                    .map(|i| i as u8)
                    .ok_or_else(|| unknown_variant(b, names))
            }
            Head::Bin(b) => names
                .iter()
                .position(|n| n.as_bytes() == b)
                .map(|i| i as u8)
                .ok_or_else(|| unknown_variant(b, names)),
            Head::UInt(v) if v < names.len() as u64 => Ok(v as u8),
            Head::UInt(v) => Err(variant_index(v, names.len())),
            other => Err(invalid_type(&other, "variant identifier")),
        }
    }

    /// An enum of unit variants: a name, bytes, a variant index, or a
    /// one-entry map whose value is nil (`0xc0`; any other marker returns
    /// [`ReadError::TypeMismatch`] on the marker alone).
    pub(crate) fn unit_enum(&mut self, names: &[&str]) -> Result<u8, ReadError> {
        let start = self.pos;
        if let Head::Map(n) = self.head()? {
            if n != 1 {
                return Err(ReadError::LengthMismatch(n));
            }
            let index = self.unit_enum_ident(names)?;
            let m = self.marker()?;
            return if m == 0xc0 {
                Ok(index)
            } else {
                Err(mismatch(m))
            };
        }
        self.pos = start;
        self.unit_enum_ident(names)
    }

    fn time(&mut self) -> Result<Stamp, ReadError> {
        match self.head()? {
            Head::Str(b) => {
                let text = utf8_str(b)?;
                parse_stamp(text).map_err(|e| syntax(e.into()))
            }
            other => Err(invalid_type(&other, TIME)),
        }
    }

    fn option_time(&mut self) -> Result<Option<Stamp>, ReadError> {
        let start = self.pos;
        if let Head::Nil = self.head()? {
            return Ok(None);
        }
        self.pos = start;
        self.time().map(Some)
    }

    /// `PairMap<K, V>`: a sequence of 2-tuples kept in input order; a repeated
    /// key rejects the map after its value is read.
    fn pair_map<K: PartialEq, V>(
        &mut self,
        key_bin_expect: &str,
        mut key: impl FnMut(&mut Self) -> Result<K, ReadError>,
        mut value: impl FnMut(&mut Self) -> Result<V, ReadError>,
    ) -> Result<Vec<(K, V)>, ReadError> {
        let mut out: Vec<(K, V)> = Vec::new();
        match self.head()? {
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
                            if out.iter().any(|(old, _)| *old == k) {
                                return Err(syntax("duplicate key".into()));
                            }
                            out.push((k, v));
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
            Head::Bin(b) => {
                if let Some(&first) = b.first() {
                    return Err(invalid_type(&Head::UInt(u64::from(first)), TUPLE));
                }
            }
            other => return Err(invalid_type(&other, SEQ_MAP)),
        }
        Ok(out)
    }
}

/// `NaiveDateTime::from_str` as #115 runs it: `Y-m-dTH:M:S[.f]`, whitespace
/// allowed around each separator and at the end, a year of up to four digits
/// or a signed year of any width, one- or two-digit fields, up to nine
/// fraction digits kept (more are skipped), second 60 as a leap second.
pub fn parse_stamp(text: &str) -> Result<Stamp, &'static str> {
    const RANGE: &str = "input is out of range";
    const INVALID: &str = "input contains invalid characters";
    const SHORT: &str = "premature end of input";
    const TRAILING: &str = "trailing input";
    fn digits(text: &mut &str, width: usize) -> Result<i64, &'static str> {
        let n = text
            .bytes()
            .take(width)
            .take_while(u8::is_ascii_digit)
            .count();
        if n == 0 {
            return Err(if text.is_empty() { SHORT } else { INVALID });
        }
        let value = text[..n].parse().map_err(|_| RANGE)?;
        *text = &text[n..];
        Ok(value)
    }
    let mut s = text.trim_start();
    let year = match s.as_bytes().first() {
        Some(b'+' | b'-') => {
            let negative = s.starts_with('-');
            s = &s[1..];
            let n = digits(&mut s, usize::MAX)?;
            if negative {
                -n
            } else {
                n
            }
        }
        _ => digits(&mut s, 4)?,
    };
    let mut field = [0u32; 5];
    for (i, (sep, max)) in [('-', 12), ('-', 31), ('T', 23), (':', 59), (':', 60)]
        .into_iter()
        .enumerate()
    {
        s = s.trim_start();
        s = s
            .strip_prefix(sep)
            .ok_or(if s.is_empty() { SHORT } else { INVALID })?
            .trim_start();
        let n = digits(&mut s, 2)? as u32;
        if n > max || (i < 2 && n == 0) {
            return Err(RANGE);
        }
        field[i] = n;
    }
    let mut nanos = 0;
    if let Some(rest) = s.strip_prefix('.') {
        s = rest;
        let n = digits(&mut s, 9)? as u32;
        nanos = n * 10u32.pow(9 - (rest.len() - s.len()) as u32);
        s = s.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    if !s.trim_start().is_empty() {
        return Err(TRAILING);
    }
    let year = i32::try_from(year).map_err(|_| RANGE)?;
    if !(((i32::MIN >> 13) + 1)..=((i32::MAX >> 13) - 1)).contains(&year) {
        return Err(RANGE);
    }
    let leap = year.rem_euclid(4) == 0 && (year.rem_euclid(100) != 0 || year.rem_euclid(400) == 0);
    let lengths = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let (month, day) = (field[0] as usize, field[1]);
    if day > lengths[month - 1] {
        return Err(RANGE);
    }
    let ordinal = lengths[..month - 1].iter().sum::<u32>() + day;
    let (sec, nanos) = if field[4] == 60 {
        (59, nanos + 1_000_000_000)
    } else {
        (field[4], nanos)
    };
    Ok(Stamp {
        year,
        ordinal: ordinal as u16,
        secs: field[2] * 3600 + field[3] * 60 + sec,
        nanos,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_stamp_enforces_chrono_naive_date_year_bounds() {
        assert_eq!(
            parse_stamp("+262143-01-01T00:00:00"),
            Err("input is out of range")
        );
        assert_eq!(
            parse_stamp("-262144-01-01T00:00:00"),
            Err("input is out of range")
        );
        assert_eq!(
            parse_stamp("+262142-12-31T23:59:59"),
            Ok(Stamp {
                year: 262_142,
                ordinal: 365,
                secs: 86_399,
                nanos: 0,
            })
        );
        assert_eq!(
            parse_stamp("-262143-01-01T00:00:00"),
            Ok(Stamp {
                year: -262_143,
                ordinal: 1,
                secs: 0,
                nanos: 0,
            })
        );
    }

    fn mp_str(s: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        crate::msgpack::write_str(&mut out, s);
        out
    }

    fn mp_bin(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + b.len());
        out.push(0xc4);
        out.push(b.len() as u8);
        out.extend_from_slice(b);
        out
    }

    fn mp_arr(items: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        crate::msgpack::write_array_len(&mut out, items.len());
        for item in items {
            out.extend_from_slice(item);
        }
        out
    }

    fn mp_map(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        crate::msgpack::write_map_len(&mut out, pairs.len());
        for (k, v) in pairs {
            out.extend_from_slice(k);
            out.extend_from_slice(v);
        }
        out
    }

    fn mp_u64(v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        crate::msgpack::write_u64(&mut out, v);
        out
    }

    fn env(variant: &str, payload: Vec<u8>) -> Vec<u8> {
        mp_map(&[(mp_str(variant.as_bytes()), payload)])
    }

    fn base_limits() -> Vec<u8> {
        mp_arr(&[
            mp_u64(1),
            mp_u64(2),
            mp_u64(3),
            mp_u64(4),
            mp_u64(5),
            mp_u64(6),
        ])
    }

    fn base_schema() -> Vec<u8> {
        mp_arr(&[
            mp_str(b"xyz"),
            mp_str(b"XYZ"),
            mp_bin(&[0x11; 20]),
            vec![0xc0],
            vec![0xc0],
            mp_arr(&[]),
            mp_arr(&[]),
        ])
    }

    fn base_state() -> Vec<u8> {
        mp_arr(&[
            mp_str(b"2021-03-04T05:06:07"),
            mp_str(b"2023-08-09T10:11:12.5"),
            mp_u64(0),
            mp_str(b"Na"),
            vec![0xc2],
        ])
    }

    fn hip3_with_df_fs(fs_raw: Vec<u8>) -> Vec<u8> {
        let fee = mp_arr(&[fs_raw, mp_str(b"enabled")]);
        let fee_state = mp_arr(&[fee, vec![0xc0]]);
        let df = mp_arr(&[mp_arr(&[mp_u64(1), fee_state])]);
        env(
            "Hip3",
            mp_arr(&[
                base_limits(),
                base_schema(),
                base_state(),
                mp_arr(&[mp_arr(&[])]),
                vec![0xc0],
                df,
            ]),
        )
    }

    fn base_main_fields() -> [Vec<u8>; 4] {
        [
            mp_arr(&[mp_arr(&[mp_u64(3), vec![0xfe]])]),
            mp_arr(&[mp_arr(&[mp_u64(5), mp_u64(6)])]),
            mp_arr(&[mp_u64(1), mp_u64(2)]),
            mp_arr(&[mp_u64(7)]),
        ]
    }

    #[test]
    fn f64_accepts_all_integer_widths_and_f32_with_node115_sign_preservation() {
        // Grounded in #115 FDE [0x3423120, 0x34233b4), jump table 0x77b6c8,
        // and .rodata 0x456510 / 0x4559c0 / 0x450180.
        let int_cases: &[(&[u8], f64)] = &[
            (&[0x00], 0.0),
            (&[0x05], 5.0),
            (&[0x7f], 127.0),
            (&[0xff], -1.0),
            (&[0xe0], -32.0),
            (&[0xcc, 0xff], 255.0),
            (&[0xcd, 0x03, 0xe8], 1000.0),
            (&[0xce, 0x00, 0x01, 0x86, 0xa0], 100_000.0),
            (&[0xcf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], u64::MAX as f64),
            (&[0xd0, 0x80], -128.0),
            (&[0xd1, 0xfc, 0x18], -1000.0),
            (&[0xd2, 0xff, 0xfe, 0x79, 0x60], -100_000.0),
            (&[0xd3, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], i64::MIN as f64),
        ];
        for (raw, want) in int_cases {
            let input = hip3_with_df_fs(raw.to_vec());
            let read = read_dex_metadata(&input);
            assert_eq!(read.consumed, input.len(), "raw={raw:02x?}");
            match read.result {
                Ok(MetadataRead::Hip3 { df, .. }) => {
                    assert_eq!(df.len(), 1);
                    assert_eq!(df[0].1.fs.to_bits(), want.to_bits(), "raw={raw:02x?}");
                }
                other => panic!("raw={raw:02x?} unexpected {other:?}"),
            }
        }

        // f32 (0xca) conversions including -0.0, subnormals, inf, +/-qNaN, +/-sNaN.
        let f32_cases: &[(u32, u64)] = &[
            (0x0000_0000, 0x0000_0000_0000_0000), // +0.0
            (0x8000_0000, 0x8000_0000_0000_0000), // -0.0
            (1.5f32.to_bits(), 1.5f64.to_bits()),
            ((-2.25f32).to_bits(), (-2.25f64).to_bits()),
            (0x0000_0001, (f32::from_bits(1) as f64).to_bits()), // smallest subnormal
            (0x7f80_0000, 0x7ff0_0000_0000_0000), // +inf
            (0xff80_0000, 0xfff0_0000_0000_0000), // -inf
            (0x7fc0_0000, 0x7ff8_0000_0000_0000), // +qNaN
            (0xffc0_0000, 0xfff8_0000_0000_0000), // -qNaN (sign preserved via 0x3423167..0x342318e)
            (0x7f80_0001, 0x7ff8_0000_2000_0000), // +sNaN quieted + payload shifted << 29
            (0xff80_0001, 0xfff8_0000_2000_0000), // -sNaN quieted + sign preserved
        ];
        for &(bits32, want64) in f32_cases {
            let mut raw = vec![0xca];
            raw.extend_from_slice(&bits32.to_be_bytes());
            let input = hip3_with_df_fs(raw);
            let read = read_dex_metadata(&input);
            assert_eq!(read.consumed, input.len(), "bits32={bits32:#010x}");
            match read.result {
                Ok(MetadataRead::Hip3 { df, .. }) => {
                    assert_eq!(df[0].1.fs.to_bits(), want64, "bits32={bits32:#010x}");
                }
                other => panic!("bits32={bits32:#010x} unexpected {other:?}"),
            }
        }

        // Truncated f32 payload fails closed with InvalidDataRead { message: true }.
        let truncated = read_dex_metadata(&[0xca, 0x3f, 0xc0]);
        assert_eq!(truncated.consumed, 3);
        assert_eq!(
            truncated.result,
            Err(ReadError::InvalidDataRead { message: true })
        );
    }

    #[test]
    fn f32_rejected_identically_to_node115_cvtss2sd_stubs_across_visitors() {
        let f32_one_half = [0xca, 0x3f, 0xc0, 0x00, 0x00].to_vec(); // 1.5f32
        let f32_one = [0xca, 0x3f, 0x80, 0x00, 0x00].to_vec(); // 1.0f32

        // Envelope & variant identifier (0x43fa688)
        let r = read_dex_metadata(&f32_one_half);
        assert_eq!(r.consumed, 5);
        assert_eq!(
            r.result,
            Err(syntax(
                "invalid type: floating point `1.5`, expected variant identifier".into()
            ))
        );

        // u64 / NonZeroU64 / usize (0x3819a08 / 0x3813998 / 0x15165f8)
        let mut lim = [
            mp_u64(1),
            mp_u64(2),
            mp_u64(3),
            mp_u64(4),
            mp_u64(5),
            mp_u64(6),
        ];
        for (idx, expect) in [(0, "u64"), (4, "a nonzero u64"), (5, "usize")] {
            let mut l = lim.clone();
            l[idx] = f32_one.clone();
            let input = env("Hip3", mp_arr(&[mp_arr(&l), base_schema(), base_state()]));
            assert_eq!(
                read_dex_metadata(&input).result,
                Err(syntax(format!(
                    "invalid type: floating point `1.0`, expected {expect}"
                )))
            );
        }
        lim[0] = mp_u64(1);

        // bool (0x3815778), unit_enum (0x43fc8b8), time (0x155d7e8)
        let st_bool = mp_arr(&[
            mp_str(b"2021-03-04T05:06:07"),
            mp_str(b"2021-03-04T05:06:07"),
            mp_u64(0),
            mp_str(b"Na"),
            f32_one.clone(),
        ]);
        assert_eq!(
            read_dex_metadata(&env("Hip3", mp_arr(&[mp_arr(&lim), base_schema(), st_bool]))).result,
            Err(syntax(
                "invalid type: floating point `1.0`, expected a boolean".into()
            ))
        );
        let st_enum = mp_arr(&[
            mp_str(b"2021-03-04T05:06:07"),
            mp_str(b"2021-03-04T05:06:07"),
            mp_u64(0),
            f32_one.clone(),
            vec![0xc2],
        ]);
        assert_eq!(
            read_dex_metadata(&env("Hip3", mp_arr(&[mp_arr(&lim), base_schema(), st_enum]))).result,
            Err(syntax(
                "invalid type: floating point `1.0`, expected variant identifier".into()
            ))
        );
        let st_time = mp_arr(std::slice::from_ref(&f32_one_half));
        assert_eq!(
            read_dex_metadata(&env("Hip3", mp_arr(&[mp_arr(&lim), base_schema(), st_time]))).result,
            Err(syntax(
                "invalid type: floating point `1.5`, expected a formatted date and time string"
                    .into()
            ))
        );

        // NtliPriv (0x41e48a8), NtlPriv (0x41e68f8), oiset (0x3819c08)
        let mut mf = base_main_fields();
        mf[0] = mp_arr(&[mp_arr(&[mp_u64(3), f32_one_half.clone()])]);
        assert_eq!(
            read_dex_metadata(&env("Main", mp_arr(&mf))).result,
            Err(syntax(
                "invalid type: floating point `1.5`, expected i64 for NtliPriv".into()
            ))
        );
        let mut mf = base_main_fields();
        mf[1] = mp_arr(&[mp_arr(&[mp_u64(5), f32_one_half.clone()])]);
        assert_eq!(
            read_dex_metadata(&env("Main", mp_arr(&mf))).result,
            Err(syntax(
                "invalid type: floating point `1.5`, expected u64 for NtlPriv".into()
            ))
        );
        let mut mf = base_main_fields();
        mf[3] = f32_one.clone();
        assert_eq!(
            read_dex_metadata(&env("Main", mp_arr(&mf))).result,
            Err(syntax(
                "invalid type: floating point `1.0`, expected a sequence".into()
            ))
        );
    }

    #[test]
    fn exhaustive_256_marker_sweep_never_returns_unmodeled_at_any_grammar_position() {
        let assert_no_unmodeled = |ctx: &str, m: u8, bytes: &[u8]| {
            let read = read_dex_metadata(bytes);
            assert!(
                !matches!(read.result, Err(ReadError::Unmodeled(_))),
                "returned Unmodeled at {ctx} for marker {m:#04x}: {:?}",
                read.result
            );
        };

        for m in 0u8..=255 {
            // Pad with 20 zero bytes so fixed-width / short-length headers decode
            // completely into every visitor arm instead of stopping at EOF.
            let mut probe = Vec::with_capacity(21);
            probe.push(m);
            probe.extend_from_slice(&[0u8; 20]);

            // 1. Envelope & bare marker
            assert_no_unmodeled("envelope-single", m, &[m]);
            assert_no_unmodeled("envelope-padded", m, &probe);
            // 2. Variant identifier inside fixmap(1)
            assert_no_unmodeled("variant-key", m, &mp_map(&[(probe.clone(), mp_arr(&[]))]));
            // 3. Hip3 & Main payloads
            assert_no_unmodeled("hip3-payload", m, &env("Hip3", probe.clone()));
            assert_no_unmodeled("main-payload", m, &env("Main", probe.clone()));
            // 4. Hip3 map key & unknown value
            assert_no_unmodeled(
                "hip3-map-key",
                m,
                &env("Hip3", mp_map(&[(probe.clone(), mp_u64(1))])),
            );
            assert_no_unmodeled(
                "hip3-skip-val",
                m,
                &env("Hip3", mp_map(&[(mp_str(b"x"), probe.clone())])),
            );
            // 5. Limits payload & u64 / NonZeroU64 / usize slots
            assert_no_unmodeled(
                "limits-payload",
                m,
                &env("Hip3", mp_arr(&[probe.clone(), base_schema(), base_state()])),
            );
            assert_no_unmodeled(
                "limits-u64",
                m,
                &env(
                    "Hip3",
                    mp_arr(&[
                        mp_arr(&[
                            probe.clone(),
                            mp_u64(2),
                            mp_u64(3),
                            mp_u64(4),
                            mp_u64(5),
                            mp_u64(6),
                        ]),
                        base_schema(),
                        base_state(),
                    ]),
                ),
            );
            // 6. Boxed schema payload
            assert_no_unmodeled(
                "boxed-schema",
                m,
                &env("Hip3", mp_arr(&[base_limits(), probe.clone(), base_state()])),
            );
            // 7. State time / disabled_state / disabled_state map key & val / m bool
            assert_no_unmodeled(
                "state-time",
                m,
                &env(
                    "Hip3",
                    mp_arr(&[base_limits(), base_schema(), mp_arr(&[probe.clone()])]),
                ),
            );
            assert_no_unmodeled(
                "state-enum",
                m,
                &env(
                    "Hip3",
                    mp_arr(&[
                        base_limits(),
                        base_schema(),
                        mp_arr(&[
                            mp_str(b"2021-03-04T05:06:07"),
                            mp_str(b"2021-03-04T05:06:07"),
                            mp_u64(0),
                            probe.clone(),
                            vec![0xc2],
                        ]),
                    ]),
                ),
            );
            assert_no_unmodeled(
                "state-enum-map1-key",
                m,
                &env(
                    "Hip3",
                    mp_arr(&[
                        base_limits(),
                        base_schema(),
                        mp_arr(&[
                            mp_str(b"2021-03-04T05:06:07"),
                            mp_str(b"2021-03-04T05:06:07"),
                            mp_u64(0),
                            mp_map(&[(probe.clone(), vec![0xc0])]),
                            vec![0xc2],
                        ]),
                    ]),
                ),
            );
            assert_no_unmodeled(
                "state-enum-map1-val",
                m,
                &env(
                    "Hip3",
                    mp_arr(&[
                        base_limits(),
                        base_schema(),
                        mp_arr(&[
                            mp_str(b"2021-03-04T05:06:07"),
                            mp_str(b"2021-03-04T05:06:07"),
                            mp_u64(0),
                            mp_map(&[(mp_str(b"Na"), probe.clone())]),
                            vec![0xc2],
                        ]),
                    ]),
                ),
            );
            assert_no_unmodeled(
                "state-bool",
                m,
                &env(
                    "Hip3",
                    mp_arr(&[
                        base_limits(),
                        base_schema(),
                        mp_arr(&[
                            mp_str(b"2021-03-04T05:06:07"),
                            mp_str(b"2021-03-04T05:06:07"),
                            mp_u64(0),
                            mp_str(b"Na"),
                            probe.clone(),
                        ]),
                    ]),
                ),
            );
            // 8. Backstop pair_map, element, and NtlPriv
            assert_no_unmodeled(
                "backstop-pm",
                m,
                &env(
                    "Hip3",
                    mp_arr(&[
                        base_limits(),
                        base_schema(),
                        base_state(),
                        mp_arr(&[probe.clone()]),
                    ]),
                ),
            );
            assert_no_unmodeled(
                "backstop-elem",
                m,
                &env(
                    "Hip3",
                    mp_arr(&[
                        base_limits(),
                        base_schema(),
                        base_state(),
                        mp_arr(&[mp_arr(&[probe.clone()])]),
                    ]),
                ),
            );
            assert_no_unmodeled(
                "backstop-ntl",
                m,
                &env(
                    "Hip3",
                    mp_arr(&[
                        base_limits(),
                        base_schema(),
                        base_state(),
                        mp_arr(&[mp_arr(&[mp_arr(&[mp_bin(&[1; 20]), probe.clone()])])]),
                    ]),
                ),
            );
            // 9. Star state approved user
            assert_no_unmodeled(
                "ss-approved",
                m,
                &env(
                    "Hip3",
                    mp_arr(&[
                        base_limits(),
                        base_schema(),
                        base_state(),
                        mp_arr(&[mp_arr(&[])]),
                        mp_arr(&[mp_arr(&[mp_arr(&[mp_bin(&[1; 20]), probe.clone()])])]),
                    ]),
                ),
            );
            // 10. df f64 & fee_state & fee
            assert_no_unmodeled("df-f64", m, &hip3_with_df_fs(probe.clone()));
            // 11. Main NtliPriv, l1map elem, guard, and oiset
            let mut mf = base_main_fields();
            mf[0] = mp_arr(&[mp_arr(&[mp_u64(3), probe.clone()])]);
            assert_no_unmodeled("main-ntli", m, &env("Main", mp_arr(&mf)));
            let mut mf = base_main_fields();
            mf[0] = mp_arr(&[probe.clone()]);
            assert_no_unmodeled("main-l1-elem", m, &env("Main", mp_arr(&mf)));
            let mut mf = base_main_fields();
            mf[2] = probe.clone();
            assert_no_unmodeled("main-guard", m, &env("Main", mp_arr(&mf)));
            let mut mf = base_main_fields();
            mf[3] = probe;
            assert_no_unmodeled("main-oiset", m, &env("Main", mp_arr(&mf)));
        }
    }

    #[test]
    fn newly_modeled_boundaries_and_round_trips_match_node115() {
        // 1. Bare variant indices 0/1 and bin names reject as unit variants;
        //    reserved 0xc1 fails closed with TypeMismatch.
        for raw in [
            vec![0x00],
            vec![0x01],
            vec![0xcc, 0x00],
            vec![0xcd, 0x00, 0x01],
            vec![0xcf, 0, 0, 0, 0, 0, 0, 0, 1],
            mp_bin(b"Hip3"),
            mp_bin(b"Main"),
        ] {
            let r = read_dex_metadata(&raw);
            assert_eq!(r.consumed, raw.len());
            assert_eq!(
                r.result,
                Err(syntax(
                    "invalid type: unit variant, expected struct variant".into()
                ))
            );
        }
        assert_eq!(
            read_dex_metadata(&[0xc1]),
            Read {
                result: Err(ReadError::TypeMismatch {
                    marker: 0xc1,
                    len: None,
                }),
                consumed: 1,
            }
        );

        // 2. Hip3Limits and RecentOiBucketGuard decoded from MessagePack `bin`
        //    (`BytesSeq` ignores trailing bytes beyond field count).
        let hip3_bin_limits = env(
            "Hip3",
            mp_arr(&[
                mp_bin(&[255, 254, 253, 252, 251, 250, 99]),
                base_schema(),
                base_state(),
            ]),
        );
        let r = read_dex_metadata(&hip3_bin_limits);
        assert_eq!(r.consumed, hip3_bin_limits.len());
        match r.result {
            Ok(MetadataRead::Hip3 { limits, .. }) => {
                assert_eq!(limits.total_oi_cap2, 255);
                assert_eq!(limits.oi_sz_cap_per_perp, 254);
                assert_eq!(limits.max_transfer_ntl2, 253);
                assert_eq!(limits.max_under_initial_margin_transfer_ntl2, 252);
                assert_eq!(limits.daily_px_range.get(), 251);
                assert_eq!(limits.max_n_users_with_positions, 250);
            }
            other => panic!("unexpected {other:?}"),
        }

        // 5-byte bin with byte[4] == 0 hits NonZeroU64 before invalid length 5.
        let hip3_bin5_zero = env(
            "Hip3",
            mp_arr(&[mp_bin(&[1, 2, 3, 4, 0]), base_schema(), base_state()]),
        );
        assert_eq!(
            read_dex_metadata(&hip3_bin5_zero).result,
            Err(syntax(
                "invalid value: integer `0`, expected a nonzero u64".into()
            ))
        );

        let mut mf = base_main_fields();
        mf[2] = mp_bin(&[200, 150, 7]);
        let main_bin_guard = env("Main", mp_arr(&mf));
        let r = read_dex_metadata(&main_bin_guard);
        assert_eq!(r.consumed, main_bin_guard.len());
        match r.result {
            Ok(MetadataRead::Main {
                reset_recent_oi_bucket_guard: g,
                ..
            }) => {
                assert_eq!(g.last_bucket, 200);
                assert_eq!(g.bucket_millis, 150);
            }
            other => panic!("unexpected {other:?}"),
        }

        // 3. Main NtliPriv & NtlPriv 2-element sequences, i64::MIN/MAX bounds,
        //    and LengthMismatch(2) on 3-element sequences.
        let mut mf = base_main_fields();
        mf[0] = mp_arr(&[
            mp_arr(&[
                mp_u64(1),
                mp_arr(&[vec![0xd3, 0x80, 0, 0, 0, 0, 0, 0, 0], mp_str(b"phantom")]),
            ]),
            mp_arr(&[mp_u64(2), mp_u64(i64::MAX as u64)]),
        ]);
        mf[1] = mp_arr(&[mp_arr(&[
            mp_u64(9),
            mp_arr(&[mp_u64(u64::MAX), mp_map(&[(mp_str(b"k"), vec![0xc0])])]),
        ])]);
        let main_seq = env("Main", mp_arr(&mf));
        let r = read_dex_metadata(&main_seq);
        assert_eq!(r.consumed, main_seq.len());
        match r.result {
            Ok(MetadataRead::Main {
                asset_to_recent_oi,
                override_max_oi_per_second,
                ..
            }) => {
                assert_eq!(asset_to_recent_oi.get(&1), Some(&i64::MIN));
                assert_eq!(asset_to_recent_oi.get(&2), Some(&i64::MAX));
                assert_eq!(override_max_oi_per_second.get(&9), Some(&u64::MAX));
            }
            other => panic!("unexpected {other:?}"),
        }

        // 4. Ext headers in skip() vs rejecting visitors.
        let ext_skip = env(
            "Hip3",
            mp_map(&[
                (mp_str(b"ext1"), vec![0xd4, 0x01, 0xaa]),
                (mp_str(b"ext8"), vec![0xc7, 0x02, 0x05, 0x11, 0x22]),
                (mp_str(b"limits"), base_limits()),
                (mp_str(b"schema"), base_schema()),
                (mp_str(b"state"), base_state()),
            ]),
        );
        let r = read_dex_metadata(&ext_skip);
        assert!(r.result.is_ok(), "unexpected {:?}", r.result);
        assert_eq!(r.consumed, ext_skip.len());

        // Rejecting visitor consumes only ext header + length, not type/data.
        let r = read_dex_metadata(&[0xc7, 0x02, 0x05, 0x11, 0x22]);
        assert_eq!(r.consumed, 2);
        assert_eq!(
            r.result,
            Err(syntax(
                "invalid type: newtype struct, expected variant identifier".into()
            ))
        );

        // 5. Large integral f32::MAX as f64 uses shortest decimal + `.0` (matching #115).
        let f32_max = [0xca, 0x7f, 0x7f, 0xff, 0xff];
        let r = read_dex_metadata(&env("Hip3", f32_max.to_vec()));
        assert_eq!(
            r.result,
            Err(syntax(
                "invalid type: floating point `340282346638528860000000000000000000000.0`, expected struct variant MainOrHip3::Hip3".into()
            ))
        );
    }
}
