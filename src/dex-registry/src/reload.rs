//! Reconstitute a live DEX row from #115's MessagePack reader (0x17b9270).
//!
//! The guarantee is for the decoded state. The reader has already applied
//! defaults, sorted L1 maps, and discarded unknown wire fields. The optional
//! HIP-3 payloads in [`DexMetadata`] are stored in named mode. Persist these
//! rows with [`WireMode::Map`]: the compact writer omits absent fields even
//! before a present field, shifting its position on reload.
//!
//! See `research/work-items/RE-007-i3920-metadata-reload`.

use std::collections::BTreeSet;

use crate::{
    date_time_display::{render_date, render_time, Date, Time},
    disabled_record::Timestamp,
    disabled_state_codec::DisabledState,
    format_address_hex,
    metadata_reader::{read_dex_metadata, DeployerFeeState, GrowthMode, MetadataRead, Stamp},
    msgpack::{write_array_len, write_str, write_u64},
    schema::{DexMetadata, Hip3State, WireMode},
    schema_reader::ReadError,
    Address,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReloadError {
    /// The #115 reader's error and stopping position.
    Read {
        error: ReadError,
        consumed: usize,
    },
    /// A complete value followed by more input. This is a framing error
    /// of [`decode_exact`], not an error returned by the prefix reader.
    TrailingBytes {
        consumed: usize,
    },
    // The remaining errors cover hand-constructed MetadataRead values that
    // could not have come from a successful #115 read.
    InvalidTimestamp(Stamp),
    InvalidDisabledState(u8),
    ZeroBucketMillis,
    DuplicateBackstopUser(Address),
    DuplicateFeeAsset(u64),
    LengthOverflow,
}

/// Decode exactly one complete record. For a stream of concatenated records
/// use [`read_dex_metadata`] and [`DexMetadata::try_from`] on its result.
pub fn decode_exact(input: &[u8]) -> Result<DexMetadata, ReloadError> {
    let read = read_dex_metadata(input);
    let consumed = read.consumed;
    let record = read
        .result
        .map_err(|error| ReloadError::Read { error, consumed })?;
    if consumed != input.len() {
        return Err(ReloadError::TrailingBytes { consumed });
    }
    record.try_into()
}

pub(crate) fn timestamp(s: Stamp) -> Result<Timestamp, ReloadError> {
    let invalid = ReloadError::InvalidTimestamp(s);
    match (Date::new(s.year, s.ordinal), Time::new(s.secs, s.nanos)) {
        (Some(date), Some(time)) => Ok(Timestamp { date, time }),
        _ => Err(invalid),
    }
}

// The existing MessagePack writers take usize but write at most 32-bit
// lengths. Check variable-sized inputs before passing them to the writers.
fn check_len(n: usize) -> Result<(), ReloadError> {
    u32::try_from(n)
        .map(|_| ())
        .map_err(|_| ReloadError::LengthOverflow)
}

// 0x2750eb0 -> 0x224d600 -> 0x228a720. Pair order is significant.
fn backstop_payload(entries: Vec<(Address, u64)>) -> Result<Option<Vec<u8>>, ReloadError> {
    if entries.is_empty() {
        return Ok(None);
    }
    check_len(entries.len())?;
    let mut out = vec![0x81];
    write_str(&mut out, b"user_to_deposit");
    write_array_len(&mut out, entries.len());
    let mut seen = BTreeSet::new();
    for (user, deposit) in entries {
        if !seen.insert(user) {
            return Err(ReloadError::DuplicateBackstopUser(user));
        }
        out.push(0x92);
        write_str(&mut out, format_address_hex(&user).as_bytes());
        write_u64(&mut out, deposit);
    }
    Ok(Some(out))
}

// 0x224b130 -> 0x228e480 -> 0x2bc4cf0. The writer copies the bits of fs
// unchanged through bswap at 0x2bc4e02, including signed zero and NaNs.
pub(crate) fn fee_payload(entries: Vec<(u64, DeployerFeeState)>) -> Result<Option<Vec<u8>>, ReloadError> {
    if entries.is_empty() {
        return Ok(None);
    }
    check_len(entries.len())?;
    let mut out = Vec::new();
    write_array_len(&mut out, entries.len());
    let mut seen = BTreeSet::new();
    for (asset, fee) in entries {
        if !seen.insert(asset) {
            return Err(ReloadError::DuplicateFeeAsset(asset));
        }
        out.push(0x92);
        write_u64(&mut out, asset);
        out.push(0x82);
        write_str(&mut out, b"df");
        out.push(0x82);
        write_str(&mut out, b"fs");
        out.push(0xcb);
        out.extend_from_slice(&fee.fs.to_be_bytes());
        write_str(&mut out, b"gm");
        write_str(
            &mut out,
            match fee.gm {
                GrowthMode::Enabled => b"enabled",
                GrowthMode::Disabled => b"disabled",
                GrowthMode::Blocked => b"blocked",
            },
        );
        write_str(&mut out, b"lct");
        if let Some(stamp) = fee.lct {
            let s = timestamp(stamp)?;
            let text = format!(
                "{}T{}",
                render_date(s.date).as_str(),
                render_time(s.time).as_str()
            );
            write_str(&mut out, text.as_bytes());
        } else {
            out.push(0xc0);
        }
    }
    Ok(Some(out))
}

impl TryFrom<MetadataRead> for DexMetadata {
    type Error = ReloadError;

    fn try_from(value: MetadataRead) -> Result<Self, Self::Error> {
        match value {
            MetadataRead::Main {
                asset_to_recent_oi,
                override_max_oi_per_second,
                reset_recent_oi_bucket_guard,
                assets_at_open_interest_cap,
            } => {
                if reset_recent_oi_bucket_guard.bucket_millis == 0 {
                    return Err(ReloadError::ZeroBucketMillis);
                }
                check_len(asset_to_recent_oi.len())?;
                check_len(override_max_oi_per_second.len())?;
                check_len(assets_at_open_interest_cap.len())?;
                Ok(Self::Main {
                    asset_to_recent_oi: asset_to_recent_oi.into_iter().collect(),
                    override_max_oi_per_second: override_max_oi_per_second.into_iter().collect(),
                    reset_recent_oi_bucket_guard,
                    assets_at_open_interest_cap,
                })
            }
            MetadataRead::Hip3 {
                limits,
                schema,
                state,
                backstop,
                ss,
                df,
            } => {
                check_len(schema.name.len())?;
                check_len(schema.full_name.len())?;
                check_len(schema.asset_to_oi_cap.len())?;
                // At most 23 distinct action keys. Each address set varies.
                for users in schema.sub_deployers.permissions.values() {
                    check_len(users.len())?;
                }
                let state = Hip3State {
                    last_settlement_time: timestamp(state.last_settlement_time)?,
                    deploy_time: timestamp(state.deploy_time)?,
                    n_reserve_deployments_used: state.n_reserve_deployments_used,
                    disabled_state: DisabledState::from_tag(state.disabled_state)
                        .ok_or(ReloadError::InvalidDisabledState(state.disabled_state))?,
                    m: state.m,
                };
                // 0x2bc2700 tests the two pair counts but the Option tag of
                // ss. A present, empty star record must survive as a map.
                let ss = if let Some(star) = ss {
                    check_len(star.approved.len())?;
                    check_len(star.mes.len())?;
                    let mut out = Vec::new();
                    star.encode_msgpack(WireMode::Map, &mut out);
                    Some(out)
                } else {
                    None
                };
                Ok(Self::Hip3 {
                    limits,
                    schema,
                    state,
                    backstop_liquidator_state: backstop_payload(backstop)?,
                    ss,
                    df: fee_payload(df)?,
                })
            }
        }
    }
}

#[cfg(all(test, target_pointer_width = "64"))]
#[test]
fn messagepack_length_limit_is_inclusive() {
    assert_eq!(check_len(u32::MAX as usize), Ok(()));
    assert_eq!(check_len(1 << 32), Err(ReloadError::LengthOverflow));
}
