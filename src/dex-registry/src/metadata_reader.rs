//! Reload of one per-DEX `Main` / `Hip3` record from MessagePack, as the node
//! #115 rmp-serde reader `0x17b9270` (FDE `[0x17b9270, 0x17b9505)`) does it,
//! with the struct-variant visitors `0x1c31270` (`Hip3`, FDE
//! `[0x1c31270, 0x1c34292)`) and `0x1a568d0` (`Main`) it calls.
//!
//! Established by running that reader and every function it reaches from the
//! pinned binary in the offline interpreter (packet
//! `research/work-items/RE-007-i3920-dex-metadata-reader`, `oracle.tsv`). The
//! model returns the decoded record or the error the reader returns, and the
//! number of input bytes consumed before it returned. The `schema` record is
//! read by [`crate::schema_reader`].
//!
//! Only the input forms listed in that packet are established. A path the
//! packet did not observe returns [`ReadError::Unmodeled`] instead of a guess.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    schema::{Hip3ApprovedUserState, Hip3Limits, Hip3Schema, Hip3StarState, RecentOiBucketGuard},
    schema_reader::{
        invalid_length, invalid_type, mismatch, syntax, Head, ReadError, Reader, L1MAP, TUPLE,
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
    U64,
    Usize,
    NonZero,
}

impl Int {
    const fn text(self) -> &'static str {
        match self {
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
            // Not a map: a bare variant identifier, which names no struct.
            self.pos = start;
            return Err(match self.variant()? {
                Ok(_) if matches!(m, 0x00..=0x7f | 0xcc..=0xcf) => {
                    ReadError::Unmodeled("bare variant index")
                }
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

    /// The variant identifier: `Ok(Ok(index))`, `Ok(Err(e))` for a rejected
    /// identifier, `Err` for a read failure.
    fn variant(&mut self) -> Result<Result<usize, ReadError>, ReadError> {
        let head = self.head()?;
        Ok(match head {
            Head::Str(b) | Head::Bin(b) => match b {
                b"Main" => Ok(0),
                b"Hip3" => Ok(1),
                _ => Err(unknown_variant(b, &["Main", "Hip3"])),
            },
            Head::UInt(v @ (0 | 1)) => Ok(v as usize),
            Head::UInt(v) => Err(variant_index(v, 2)),
            Head::Nil
            | Head::Bool(_)
            | Head::Int(_)
            | Head::Float(_)
            | Head::Array(_)
            | Head::Ext => Err(invalid_type(&head, "variant identifier")),
            Head::Map(_) => Err(ReadError::Unmodeled("map variant identifier")),
        })
    }

    /// Opens a struct; a byte array is offered as a sequence of its bytes and
    /// returned to the caller as `Err(Ok(bytes))`.
    fn open(&mut self, expect: &str) -> Result<Result<Form, &'a [u8]>, ReadError> {
        let head = self.head()?;
        Ok(match head {
            Head::Array(n) => Ok(Form::Seq(n)),
            Head::Map(n) => Ok(Form::Map(n)),
            Head::Bin(b) if b.is_empty() => Ok(Form::Seq(0)),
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
                        Head::Int(v) if v >= 0 => {
                            return Err(ReadError::Unmodeled("signed field index"))
                        }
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
            limits: limits.ok_or(ReadError::Unmodeled("limits"))?,
            schema: Box::new(schema.ok_or(ReadError::Unmodeled("schema"))?),
            state: state.ok_or(ReadError::Unmodeled("state"))?,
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
            // One byte is one accepted integer, then the sequence ends.
            Err(b) if b.len() == 1 => return Err(invalid_length(1, &with_len(LIMITS, 6))),
            Err(_) => return Err(ReadError::Unmodeled("limits from bytes")),
        };
        let mut v = [None; 6];
        let spec = NAMES.map(|n| (n, Req::Required));
        self.fields(form, LIMITS, &spec, |rd, i| {
            v[i] = Some(rd.uint(KINDS[i])?);
            Ok(())
        })?;
        let get = |i: usize| v[i].ok_or(ReadError::Unmodeled("limits field"));
        Ok(Hip3Limits {
            total_oi_cap2: get(0)?,
            oi_sz_cap_per_perp: get(1)?,
            max_transfer_ntl2: get(2)?,
            max_under_initial_margin_transfer_ntl2: get(3)?,
            daily_px_range: std::num::NonZeroU64::new(get(4)?)
                .ok_or(ReadError::Unmodeled("zero"))?,
            max_n_users_with_positions: get(5)?,
        })
    }

    fn boxed_schema(&mut self) -> Result<Hip3Schema, ReadError> {
        let start = self.pos;
        if let Head::Bin(b) = self.head()? {
            if let Some(&first) = b.first() {
                return Err(invalid_type(&Head::UInt(u64::from(first)), "a string"));
            }
            return Err(ReadError::Unmodeled("schema from empty bytes"));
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
            last_settlement_time: lst.ok_or(ReadError::Unmodeled("last_settlement_time"))?,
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
                users = Some(rd.pair_map(Self::address, Self::ntl)?);
                Ok(())
            },
        )?;
        users.ok_or(ReadError::Unmodeled("user_to_deposit"))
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
                    approved = Some(rd.l1map(Self::address, Self::approved)?);
                } else {
                    mes = Some(rd.l1map(|r| r.uint(Int::U64), |r| r.uint(Int::U64))?);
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
        let form = match self.head()? {
            Head::Nil => return Ok(None),
            Head::Array(n) => Form::Seq(n),
            Head::Map(n) => Form::Map(n),
            _ => return Err(ReadError::Unmodeled("approved user state")),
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
        self.pair_map(|r| r.uint(Int::Usize), Self::fee_state)
    }

    fn fee_state(&mut self) -> Result<DeployerFeeState, ReadError> {
        let form = match self.open(FEE_STATE)? {
            Ok(form) => form,
            Err(_) => return Err(ReadError::Unmodeled("fee state from bytes")),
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
        let (fs, gm) = fee.ok_or(ReadError::Unmodeled("df"))?;
        Ok(DeployerFeeState {
            fs,
            gm,
            lct: lct.flatten(),
        })
    }

    fn fee(&mut self) -> Result<(f64, GrowthMode), ReadError> {
        let form = match self.open(FEE)? {
            Ok(form) => form,
            Err(_) => return Err(ReadError::Unmodeled("fee from bytes")),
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
            fs.ok_or(ReadError::Unmodeled("fs"))?,
            gm.ok_or(ReadError::Unmodeled("gm"))?,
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
                0 => recent = Some(rd.l1map(|r| r.uint(Int::Usize), Self::signed)?),
                1 => over = Some(rd.l1map(|r| r.uint(Int::Usize), |r| r.uint(Int::U64))?),
                2 => guard = Some(rd.guard()?),
                _ => set = Some(rd.usize_set()?),
            }
            Ok(())
        })?;
        let missing = ReadError::Unmodeled("main field");
        Ok(MetadataRead::Main {
            asset_to_recent_oi: recent.ok_or(missing.clone())?,
            override_max_oi_per_second: over.ok_or(missing.clone())?,
            reset_recent_oi_bucket_guard: guard.ok_or(missing.clone())?,
            assets_at_open_interest_cap: set.ok_or(missing)?,
        })
    }

    fn guard(&mut self) -> Result<RecentOiBucketGuard, ReadError> {
        let form = match self.open(GUARD)? {
            Ok(form) => form,
            Err(_) => return Err(ReadError::Unmodeled("guard from bytes")),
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
            last_bucket: last.ok_or(ReadError::Unmodeled("last_bucket"))?,
            bucket_millis: millis.ok_or(ReadError::Unmodeled("bucket_millis"))?,
        })
    }

    fn usize_set(&mut self) -> Result<BTreeSet<u64>, ReadError> {
        match self.head()? {
            Head::Array(n) => (0..n).map(|_| self.uint(Int::Usize)).collect(),
            _ => Err(ReadError::Unmodeled("open-interest set")),
        }
    }

    // -- values ----------------------------------------------------------------
    /// An integer read directly: a string, byte array, array or map marker
    /// fails on the marker alone.
    fn uint(&mut self, kind: Int) -> Result<u64, ReadError> {
        let start = self.pos;
        let m = self.marker()?;
        match m {
            0x80..=0xbf | 0xc4 | 0xd9 => return Err(mismatch(m)),
            0xc5 | 0xc6 | 0xda..=0xdf | 0xc1 | 0xc7..=0xca | 0xd4..=0xd8 => {
                return Err(ReadError::Unmodeled("integer marker"))
            }
            _ => self.pos = start,
        }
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
        if v == 0 && matches!(kind, Int::NonZero) {
            return Err(syntax(format!(
                "invalid value: integer `0`, expected {}",
                kind.text()
            )));
        }
        Ok(v)
    }

    /// A `u64` field read directly (the `NtlPriv` newtype's sequence form).
    pub(crate) fn plain_u64(&mut self) -> Result<u64, ReadError> {
        self.uint(Int::U64)
    }

    fn signed(&mut self) -> Result<i64, ReadError> {
        match self.head()? {
            Head::UInt(v) if v <= i64::MAX as u64 => Ok(v as i64),
            Head::Int(v) => Ok(v),
            _ => Err(ReadError::Unmodeled("i64")),
        }
    }

    fn float(&mut self) -> Result<f64, ReadError> {
        let m = *self.buf.get(self.pos).ok_or(ReadError::InvalidMarkerRead)?;
        match m {
            0xa0..=0xbf => {
                self.pos += 1;
                Err(mismatch(m))
            }
            0xc0 | 0xcb => match self.head()? {
                Head::Float(v) => Ok(v),
                other => Err(invalid_type(&other, "f64")),
            },
            _ => Err(ReadError::Unmodeled("f64")),
        }
    }

    fn boolean(&mut self) -> Result<bool, ReadError> {
        match self.head()? {
            Head::Bool(b) => Ok(b),
            other @ (Head::Nil | Head::UInt(_)) => Err(invalid_type(&other, "a boolean")),
            _ => Err(ReadError::Unmodeled("bool")),
        }
    }

    /// An enum of unit variants: a name, a variant index, or a one-entry map
    /// whose value is nil.
    fn unit_enum(&mut self, names: &[&str]) -> Result<u8, ReadError> {
        match self.head()? {
            Head::Str(b) => names
                .iter()
                .position(|n| n.as_bytes() == b)
                .map(|i| i as u8)
                .ok_or_else(|| unknown_variant(b, names)),
            Head::UInt(v) if v < names.len() as u64 => Ok(v as u8),
            Head::UInt(v) => Err(variant_index(v, names.len())),
            Head::Map(1) => {
                let index = match self.head()? {
                    Head::Str(b) => names
                        .iter()
                        .position(|n| n.as_bytes() == b)
                        .ok_or_else(|| unknown_variant(b, names))?,
                    _ => return Err(ReadError::Unmodeled("enum map key")),
                };
                match self.head()? {
                    Head::Nil => Ok(index as u8),
                    _ => Err(ReadError::Unmodeled("unit variant payload")),
                }
            }
            other @ Head::Nil => Err(invalid_type(&other, "variant identifier")),
            _ => Err(ReadError::Unmodeled("enum")),
        }
    }

    fn time(&mut self) -> Result<Stamp, ReadError> {
        match self.head()? {
            Head::Str(b) => {
                let text = std::str::from_utf8(b).map_err(|_| ReadError::Unmodeled("time utf8"))?;
                parse_stamp(text).map_err(|e| syntax(e.into()))
            }
            other @ (Head::UInt(_) | Head::Int(_) | Head::Nil | Head::Bin(_)) => {
                Err(invalid_type(&other, TIME))
            }
            _ => Err(ReadError::Unmodeled("time")),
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
                        other @ (Head::UInt(_) | Head::Int(_)) => {
                            return Err(invalid_type(&other, TUPLE))
                        }
                        _ => return Err(ReadError::Unmodeled("pair map element")),
                    }
                }
            }
            Head::Bin(b) => {
                if let Some(&first) = b.first() {
                    return Err(invalid_type(&Head::UInt(u64::from(first)), TUPLE));
                }
            }
            Head::Ext => return Err(ReadError::Unmodeled("pair map ext")),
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
}
