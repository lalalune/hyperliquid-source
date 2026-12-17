//! Named MessagePack framing shared by the two checkpoint writers at
//! 0x5480950 and 0x5481900. Child codecs supply one encoded value per call.
use super::STATE_SERIALIZE_BUF_CAPACITY;
use crate::abci_hash::ROOT_CAPTURE_SLOT_COUNT;

/// The four callers store these bytes at serializer offsets 8 through 12.
/// Byte 11 selects named keys. The other options remain opaque here.
pub const STATE_RMP_OPTIONS: [u8; 5] = [0, 4, 0, 1, 0];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointField {
    /// Index among the sixteen inputs grouped in root slot zero.
    Locus { index: usize, key: &'static str },
    /// Independent root slot from 1 through 58.
    Exchange { slot: usize, key: &'static str },
}

const LOCUS: [&str; 16] = [
    "ctx", "cls", "scl", "ftr", "ust", "chn", "pdl", "uaR", "blp", "qus", "ctr", "uac", "vlt",
    "hcm", "pmu", "msc",
];

const EXCHANGE: [&str; ROOT_CAPTURE_SLOT_COUNT - 1] = [
    "perp_dexs",
    "spot_books",
    "agent_tracker",
    "funding_distribute_guard",
    "funding_update_guard",
    "sub_account_tracker",
    "allowed_liquidators",
    "bridge2",
    "staking",
    "c_staking",
    "funding_err_dur_guard",
    "max_order_distance_from_anchor",
    "scheduled_freeze_height",
    "cancel_aggressive_orders_at_open_interest_cap_guard",
    "last_hlp_cancel_time",
    "post_only_until_time",
    "post_only_until_height",
    "spot_twap_tracker",
    "user_to_display_name",
    "book_empty_user_states_pruning_guard",
    "user_to_scheduled_cancel",
    "hyperliquidity",
    "spot_disabled",
    "prune_agent_idx",
    "max_hlp_withdraw_fraction_per_day",
    "hlp_start_of_day_account_value",
    "pvs",
    "register_token_gas_auction",
    "perp_deploy_gas_auction",
    "spot_pair_deploy_gas_auction",
    "hyper_evm",
    "vtg",
    "begin_block_logic_guard",
    "user_to_evm_state",
    "multi_sig_tracker",
    "reserve_accumulators",
    "partial_liquidation_cooldown",
    "evm_enabled",
    "validator_l1_vote_tracker",
    "staking_link_tracker",
    "action_delayer",
    "default_hip3_limits",
    "hip3_stale_mark_px_guard",
    "disabled_precompiles",
    "lvt",
    "hip3_no_cross",
    "initial_usdc_evm_system_balance",
    "validator_l1_stream_tracker",
    "user_to_evm_to_l1_wei_remaining",
    "dex_abstraction_enabled",
    "hil",
    "oh",
    "pt",
    "pmi",
    "pmn",
    "lhvt",
    "advt",
    "msc",
];

fn write_string(out: &mut Vec<u8>, name: &'static str) {
    // All literals in this schema fit fixstr or str8.
    let len = u8::try_from(name.len()).unwrap();
    if len < 32 {
        out.push(0xa0 | len);
    } else {
        out.extend_from_slice(&[0xd9, len]);
    }
    out.extend_from_slice(name.as_bytes());
}

/// Write the named state envelope. The callback appends one complete
/// MessagePack value for each input. A failed child stops dispatch immediately
/// and drops the unfinished buffer. No child is requested for the aux trailer.
pub fn encode_named_checkpoint<E>(
    mut encode: impl FnMut(CheckpointField, &mut Vec<u8>) -> Result<(), E>,
) -> Result<Vec<u8>, E> {
    let mut out = Vec::with_capacity(STATE_SERIALIZE_BUF_CAPACITY);
    out.push(0x81);
    write_string(&mut out, "exchange");
    out.push(0xde);
    out.extend_from_slice(&(ROOT_CAPTURE_SLOT_COUNT as u16).to_be_bytes());
    write_string(&mut out, "locus");
    out.push(0xde);
    out.extend_from_slice(&((LOCUS.len() + 1) as u16).to_be_bytes());
    for (index, name) in LOCUS.into_iter().enumerate() {
        write_string(&mut out, name);
        encode(CheckpointField::Locus { index, key: name }, &mut out)?;
    }
    write_string(&mut out, "aux");
    out.push(0x90);
    for (index, name) in EXCHANGE.into_iter().enumerate() {
        write_string(&mut out, name);
        encode(
            CheckpointField::Exchange {
                slot: index + 1,
                key: name,
            },
            &mut out,
        )?;
    }
    Ok(out)
}

#[derive(Debug, Eq, PartialEq)]
pub enum CompactEncodeError<E> {
    /// Local input validation for a materialized image with an invalid tag.
    InvalidTag {
        field: CheckpointField,
        value: u8,
    },
    Child(E),
}

/// Encode the two Locus enums and five flags directly from a compact image.
/// Dispatch the remaining 67 values to the caller in wire order. The flags
/// use MessagePack booleans here, even where root leaves hash a plain 0 or 1.
pub fn encode_compact_checkpoint<E>(
    image: &[u8; super::COMPACT_STATE_BYTES],
    mut encode: impl FnMut(CheckpointField, &mut Vec<u8>) -> Result<(), E>,
) -> Result<Vec<u8>, CompactEncodeError<E>> {
    use CheckpointField::{Exchange, Locus};
    use node115_chain_name_codec::ChainName;

    encode_named_checkpoint(|field, out| {
        let offset = match field {
            Locus { index: 5, .. } => 0xb9a,
            Locus { index: 6, .. } => 0xb98,
            Locus { index: 13, .. } => 0xb99,
            Exchange { slot: 23, .. } => 0x42ac,
            Exchange { slot: 38, .. } => 0x42ad,
            Exchange { slot: 46, .. } => 0x42ae,
            Exchange { slot: 50, .. } => 0x42af,
            _ => return encode(field, out).map_err(CompactEncodeError::Child),
        };
        let value = image[offset];
        let invalid = || CompactEncodeError::InvalidTag { field, value };
        match field {
            Locus { index: 5, .. } => ChainName::from_tag(value)
                .ok_or_else(invalid)?
                .append_msgpack_fixstr(out),
            Locus { index: 13, .. } => write_string(
                out,
                match value {
                    0 => "disabled",
                    1 => "reduceOnly",
                    2 => "enabled",
                    _ => return Err(invalid()),
                },
            ),
            _ if value <= 1 => out.push(0xc2 | value),
            _ => return Err(invalid()),
        }
        Ok(())
    })
}
