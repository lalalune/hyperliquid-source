//! Named Locus fields. For records with no general reader we require the
//! exact key order emitted by the two #115 named MessagePack writers.
use node115_chain_name_codec::ChainName;
use node115_checkpoint_clock_text::time_producer::DateTime;
use std::collections::BTreeSet;

use super::super::state_file::{LOCUS_FIELDS, StateFile};
use super::super::state_guards::{GuardError, body};
use super::super::state_maps::UserMap;
use super::super::state_records::{User, Value, refuse, refuse_byte, utf8};
use super::super::state_scalars::{Cursor, ScalarError, Token};
use super::super::state_trackers::Float;
use super::context::{self, Context, Hardfork, Timestamp};
use super::exchange::{Keys, named_record};
use super::wire::{self, Encode, Writer};
use super::{Error, Field, value};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Locus {
    pub ctx: Context,
    pub cls: super::clearing::Clearinghouses,
    pub scl: super::spot_clearing::SpotClearinghouse,
    pub ftr: super::fees::FeeTracker,
    pub blp: super::fees::BolePool,
    pub ust: super::accounts::Ust,
    pub vlt: super::accounts::Vaults,
    pub ctr: super::controls::ExchangeCounters,
    pub uac: super::controls::UserAbstractionCounters,
    pub chn: ChainName,
    pub pdl: bool,
    pub ua_r: UserMap<BTreeSet<Restriction>>,
    pub qus: BTreeSet<User>,
    pub hcm: Hcm,
    pub pmu: u64,
    pub msc: LocusMisc,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Hcm {
    Disabled,
    ReduceOnly,
    Enabled,
}

/// In tag order in the `uaR` member set.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Restriction {
    Perp(u64),
    Spot(u64),
    Token(u64),
    Pdi(u64),
    ActivateDexAbstraction,
    ActivateUnifiedAccount,
    AllBoleTokens,
}

named_record!(
    /// The nested `msc`, distinct from Exchange slot 58. In both named writers
    /// 0x5677cb6 passes four bytes for the last key, including the final i.
    LocusMisc {
        apw: Float = "apw",
        ape: bool = "ape",
        tse: bool = "tse",
        mts: u64 = "mts",
        nts: u64 = "nts",
        uts: UserMap<u64> = "uts",
        scri: bool = "scri",
    }
);

fn marker(cursor: &mut Cursor<'_>, expected: u8) -> Result<(), GuardError> {
    let m = cursor.take(1)?[0];
    if m != expected {
        return Err(ScalarError::Marker(m).into());
    }
    Ok(())
}

pub(super) fn text<'a>(cursor: &mut Cursor<'a>) -> Result<&'a str, GuardError> {
    let (m, token) = cursor.token()?;
    match token {
        Token::Str => utf8(body(cursor, m)?),
        _ => refuse(cursor, m, token),
    }
}

fn field<T: Value>(cursor: &mut Cursor<'_>, name: &'static str) -> Result<T, GuardError> {
    if text(cursor)? != name {
        return Err(GuardError::MissingField(name));
    }
    T::read(cursor, None)
}

impl Value for Hcm {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        match text(c)? {
            "disabled" => Ok(Self::Disabled),
            "reduceOnly" => Ok(Self::ReduceOnly),
            "enabled" => Ok(Self::Enabled),
            _ => Err(GuardError::UnknownVariant),
        }
    }
}

impl Value for ChainName {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        ChainName::from_name(text(c)?).ok_or(GuardError::UnknownVariant)
    }
}

impl Value for Hardfork {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0x82)?;
        Ok(Self {
            version: field(c, "version")?,
            round: field(c, "round")?,
        })
    }
}

impl Value for Timestamp {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        let value = DateTime::read(c, byte)?;
        Ok(Self {
            packed_date: value.date.packed,
            seconds: value.seconds_of_day,
            nanos: value.nanoseconds,
        })
    }
}

impl Value for Context {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0x8d)?;
        Ok(Self {
            hardfork_height: field(c, "hardfork_height")?,
            hardfork: field(c, "hardfork")?,
            height: field(c, "height")?,
            tx_index: field(c, "tx_index")?,
            round: field(c, "round")?,
            time: field(c, "time")?,
            prev_time: field(c, "prev_time")?,
            next_oid: field(c, "next_oid")?,
            next_lid: field(c, "next_lid")?,
            next_twap_id: field(c, "next_twap_id")?,
            system_nonce: field(c, "system_nonce")?,
            use_system_nonce: field(c, "use_system_nonce")?,
            mac: field(c, "mac")?,
        })
    }
}

impl Value for Restriction {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        if c.bytes.get(c.at) == Some(&0x81) {
            c.at += 1;
            let variant = text(c)?;
            let n = u64::read(c, None)?;
            return match variant {
                "Perp" => Ok(Self::Perp(n)),
                "Spot" => Ok(Self::Spot(n)),
                "Token" => Ok(Self::Token(n)),
                "Pdi" => Ok(Self::Pdi(n)),
                _ => Err(GuardError::UnknownVariant),
            };
        }
        match text(c)? {
            "ActivateDexAbstraction" => Ok(Self::ActivateDexAbstraction),
            "ActivateUnifiedAccount" => Ok(Self::ActivateUnifiedAccount),
            "AllBoleTokens" => Ok(Self::AllBoleTokens),
            _ => Err(GuardError::UnknownVariant),
        }
    }
}

impl Encode for Restriction {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::Perp(n) => w.record([("Perp", n)]),
            Self::Spot(n) => w.record([("Spot", n)]),
            Self::Token(n) => w.record([("Token", n)]),
            Self::Pdi(n) => w.record([("Pdi", n)]),
            Self::ActivateDexAbstraction => w.text("ActivateDexAbstraction"),
            Self::ActivateUnifiedAccount => w.text("ActivateUnifiedAccount"),
            Self::AllBoleTokens => w.text("AllBoleTokens"),
        }
    }
}

pub(super) fn read<T: Value>(state: &StateFile<'_>, index: usize) -> Result<T, Error> {
    let key = LOCUS_FIELDS[index];
    let bytes = value(state, Field::Locus { index, key })?;
    let mut c = Cursor { bytes, at: 0 };
    let result = T::read(&mut c, None).map_err(|e| Error::Locus(key, e))?;
    if c.at != bytes.len() {
        return Err(Error::Locus(key, GuardError::Desync(bytes.len() - c.at)));
    }
    Ok(result)
}

impl Locus {
    pub(super) fn read(state: &StateFile<'_>) -> Result<Self, Error> {
        Ok(Self {
            ctx: read(state, 0)?,
            cls: read(state, 1)?,
            scl: read(state, 2)?,
            ftr: read(state, 3)?,
            blp: read(state, 8)?,
            ust: read(state, 4)?,
            vlt: read(state, 12)?,
            ctr: read(state, 10)?,
            uac: read(state, 11)?,
            chn: read(state, 5)?,
            pdl: read(state, 6)?,
            ua_r: read(state, 7)?,
            qus: read(state, 9)?,
            hcm: read(state, 13)?,
            pmu: read(state, 14)?,
            msc: read(state, 15)?,
        })
    }

    pub(super) fn write(&self, index: usize, w: &mut Writer<'_>) -> wire::Result {
        match index {
            0 => {
                w.0.extend(context::encode(&self.ctx, context::Mode::Map).map_err(|_| ())?);
                Ok(())
            }
            1 => self.cls.encode(w),
            2 => self.scl.encode(w),
            3 => self.ftr.encode(w),
            8 => self.blp.encode(w),
            4 => self.ust.encode(w),
            12 => self.vlt.encode(w),
            10 => self.ctr.encode(w),
            11 => self.uac.encode(w),
            5 => w.text(self.chn.name()),
            6 => self.pdl.encode(w),
            7 => self.ua_r.encode(w),
            9 => self.qus.encode(w),
            13 => w.text(match self.hcm {
                Hcm::Disabled => "disabled",
                Hcm::ReduceOnly => "reduceOnly",
                Hcm::Enabled => "enabled",
            }),
            14 => self.pmu.encode(w),
            15 => self.msc.encode(w),
            _ => Err(()),
        }
    }
}
