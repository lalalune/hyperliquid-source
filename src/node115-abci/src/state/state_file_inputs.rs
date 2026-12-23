//! Partial root inputs from a #115 MessagePack checkpoint before startup rewrites.
//!
//! RE-012-i11358-pair23-A-named-inputs joins the Exchange map reader at
//! 0x2fd7260, the named writer at 0x5480950 and the raw slot visitors.
//! Additional fields without recovered readers use only the observed writer
//! forms. No absent field is silently replaced with a zero, nil or empty set.

use super::{
    restore::{CheckpointPrefix as Prefix, CheckpointScalar as Number, DecoderInput},
    state_file::{LOCUS_FIELDS, Layout, StateFile},
    state_gas_auctions::{EXCHANGE_GAS_AUCTIONS, GasAuction, read_gas_auctions},
    state_guards::{BucketGuard, EXCHANGE_BUCKET_GUARDS, EXCHANGE_ERR_DUR_GUARD, read_guards},
    state_records::{BackstopMode, read_records},
    state_scalars::{EXCHANGE_SCALARS, Scalar, read_scalars},
    state_times::{EXCHANGE_TIMES, decode_time, read_times},
};
use crate::abci_hash::{
    Blake3Hasher, CaptureSlot, ROOT_CAPTURE_SLOT_COUNT, ReductionNode as Node, ReductionRow,
    blake3_hash, signature_tracker::PackedDateTime,
};
use node115_checkpoint_clock_text::time_producer::DateTime;
use std::collections::BTreeSet;

/// A missing slot is unknown. A known nil option is a present subtree.
/// Slot 0 stays unknown until all sixteen Locus children have readers.
#[derive(Debug, PartialEq, Eq)]
pub struct StateFileInputs {
    pub height: u64,
    pub slots: [Option<CaptureSlot>; ROOT_CAPTURE_SLOT_COUNT],
    pub locus: [Option<Node>; 16],
}

/// Local admission failures for the measured projection, not #115 error tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    PositionalRecord,
    TrailingBytes,
    UnsupportedField(&'static str),
}

fn leaf(bytes: &[u8]) -> Node {
    Node::Leaf(blake3_hash(bytes))
}

fn word(value: u64) -> Node {
    leaf(&value.to_le_bytes())
}

fn group(values: impl IntoIterator<Item = Node>) -> Node {
    Node::Nested(
        values
            .into_iter()
            .enumerate()
            .map(|(index, value)| ReductionRow {
                index: index as u64,
                value,
            })
            .collect(),
    )
}

// In particular, an absent payload does not renumber the tag to child 0.
fn pair(payload: Option<Node>, second: Node) -> Node {
    let mut rows = Vec::with_capacity(2);
    if let Some(value) = payload {
        rows.push(ReductionRow { index: 0, value });
    }
    rows.push(ReductionRow {
        index: 1,
        value: second,
    });
    Node::Nested(rows)
}

fn optional(payload: Option<Node>) -> Node {
    let present = payload.is_some();
    pair(payload, word(u64::from(present)))
}

fn quantity(n: u64) -> Node {
    // 0x43c6a50: its second child exists but receives zero bytes.
    group([word(n), leaf(&[])])
}

fn clock(t: DateTime) -> Node {
    let packed = PackedDateTime {
        date: t.date.packed,
        secs: t.seconds_of_day,
        frac: t.nanoseconds,
    };
    leaf(&packed.leaf_bytes())
}

fn guard(g: BucketGuard) -> Node {
    group([word(g.last_bucket), word(g.bucket_millis.get())])
}

fn auction(g: GasAuction) -> Node {
    // 0x3d1ebc0 visits the six children in this order.
    group([
        guard(g.bucket_guard),
        quantity(g.start_gas_wei),
        optional(g.end_gas_wei.map(quantity)),
        word(g.token),
        word(g.initial_gas_to_last_auction_gas_ratio.get()),
        quantity(g.min_gas),
    ])
}

fn decoder(bytes: &[u8]) -> DecoderInput<'_> {
    DecoderInput::Rmp {
        span_00: bytes,
        span_10: bytes,
        byte_20: 1,
        word_22: 0x20,
        byte_24: 0,
        argument: 0,
    }
}

fn done(input: DecoderInput<'_>) -> bool {
    matches!(input, DecoderInput::Rmp { span_10: [], .. })
}

/// Exact named output profiles only. Reorder by field, reject duplicate
/// names and avoid reserving memory based on a count in the file.
fn record<'a, const N: usize>(bytes: &'a [u8], keys: [&str; N]) -> Option<[&'a [u8]; N]> {
    let mut input = decoder(bytes);
    if input.read_prefix().ok()? != Prefix::Map(N as u32) {
        return None;
    }
    let mut fields = [None; N];
    for _ in 0..N {
        let Prefix::Str(key) = input.read_prefix().ok()? else {
            return None;
        };
        let i = keys.iter().position(|name| name.as_bytes() == key)?;
        if fields[i].replace(input.take_ignored().ok()?).is_some() {
            return None;
        }
    }
    done(input).then(|| fields.map(|value| value.expect("all distinct keys present")))
}

fn value(bytes: &[u8]) -> Option<Prefix<'_>> {
    let mut input = decoder(bytes);
    let prefix = input.read_prefix().ok()?;
    done(input).then_some(prefix)
}

fn unsigned(bytes: &[u8]) -> Option<u64> {
    match value(bytes)? {
        Prefix::Scalar(Number::U8(n)) => Some(n.into()),
        Prefix::Scalar(Number::U16(n)) => Some(n.into()),
        Prefix::Scalar(Number::U32(n)) => Some(n.into()),
        Prefix::Scalar(Number::U64(n)) => Some(n),
        _ => None,
    }
}

fn flag(bytes: &[u8]) -> Option<Node> {
    match bytes {
        [0xc2] => Some(leaf(&[0])),
        [0xc3] => Some(leaf(&[1])),
        _ => None,
    }
}

fn time(bytes: &[u8]) -> Option<Node> {
    let (t, used) = decode_time(bytes).ok()?;
    (used == bytes.len()).then(|| clock(t))
}

// 0x4d93030 -> 0x43037c0. The height is child 2, distinct from
// hardfork_height and from the nested hardfork round.
fn context(bytes: &[u8]) -> Option<(u64, Node)> {
    let fields = record(
        bytes,
        [
            "hardfork_height",
            "hardfork",
            "height",
            "tx_index",
            "round",
            "time",
            "prev_time",
            "next_oid",
            "next_lid",
            "next_twap_id",
            "system_nonce",
            "use_system_nonce",
            "mac",
        ],
    )?;
    let [version, round] = record(fields[1], ["version", "round"])?;
    let height = unsigned(fields[2])?;
    let tx = match fields[3] {
        [0xc0] => None,
        bytes => Some(word(unsigned(bytes)?)),
    };
    let number = |index: usize| unsigned(fields[index]).map(word);
    Some((
        height,
        group([
            number(0)?,
            group([word(unsigned(version)?), word(unsigned(round)?)]),
            word(height),
            optional(tx),
            number(4)?,
            time(fields[5])?,
            time(fields[6])?,
            number(7)?,
            number(8)?,
            number(9)?,
            number(10)?,
            flag(fields[11])?,
            number(12)?,
        ]),
    ))
}

fn address(text: &[u8]) -> Option<[u8; 20]> {
    let hex = text.strip_prefix(b"0x")?;
    if hex.len() != 40 {
        return None;
    }
    let digit = |b| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut bytes = [0; 20];
    for (byte, pair) in bytes.iter_mut().zip(hex.chunks_exact(2)) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(bytes)
}

// Only the named writer profile is known for Locus qus (0x4511e20).
// Preserve the writer's iterator order. The two Exchange sets below
// instead use their established map readers and restored tree order.
fn qus(bytes: &[u8]) -> Option<Node> {
    let mut input = decoder(bytes);
    let Prefix::Array(count) = input.read_prefix().ok()? else {
        return None;
    };
    let mut members = BTreeSet::new();
    let mut hash = Blake3Hasher::new();
    for _ in 0..count {
        let Prefix::Str(text) = input.read_prefix().ok()? else {
            return None;
        };
        let addr = address(text)?;
        if !members.insert(addr) {
            return None;
        }
        hash.update(&addr);
    }
    done(input).then(|| {
        pair(
            (count != 0).then(|| Node::Leaf(hash.finalize())),
            word(count.into()),
        )
    })
}

// 0x5330f90 and 0x5330b20 visit the restored BTreeSet in key order.
// The decoder has already collapsed duplicate addresses.
fn restored_set(members: impl ExactSizeIterator<Item = [u8; 20]>) -> Node {
    let count = members.len();
    let mut hash = Blake3Hasher::new();
    for address in members {
        hash.update(&address);
    }
    pair(
        (count != 0).then(|| Node::Leaf(hash.finalize())),
        word(count as u64),
    )
}

fn hcm(bytes: &[u8]) -> Option<Node> {
    let tag = match value(bytes)? {
        Prefix::Str(b"disabled") => 0,
        Prefix::Str(b"reduceOnly") => 1,
        Prefix::Str(b"enabled") => 2,
        _ => return None,
    };
    Some(group([word(tag)]))
}

impl StateFile<'_> {
    /// Project a named checkpoint into the established raw captures.
    /// A refused known value aborts the projection. Unread fields stay
    /// unknown. Never use the result as a complete state or a digest.
    pub fn root_inputs(&self) -> Result<StateFileInputs, InputError> {
        use InputError::UnsupportedField as unsupported;
        if self.exchange.layout != Layout::Map || self.locus.layout != Layout::Map {
            return Err(InputError::PositionalRecord);
        }
        if self.trailing != 0 {
            return Err(InputError::TrailingBytes);
        }
        let mut slots = std::array::from_fn(|_| None);
        let mut locus = std::array::from_fn(|_| None);
        let (height, ctx) = self.locus.fields[0]
            .and_then(context)
            .ok_or(unsupported("ctx"))?;
        locus[0] = Some(ctx);
        for (index, read) in [
            (6, flag as fn(&[u8]) -> Option<Node>),
            (9, qus),
            (13, hcm),
            (14, |b| unsigned(b).map(word)),
        ] {
            let bytes = self.locus.fields[index].ok_or(unsupported(LOCUS_FIELDS[index]))?;
            locus[index] = Some(read(bytes).ok_or(unsupported(LOCUS_FIELDS[index]))?);
        }
        locus[5] = Some(leaf(&[self.chain().ok_or(unsupported("chn"))?.tag()]));
        let mut set = |index: usize, node| slots[index] = Some(CaptureSlot::Value(node));
        let scalars = read_scalars(self).map_err(|(name, _)| unsupported(name))?;
        for (field, value) in EXCHANGE_SCALARS.into_iter().zip(scalars) {
            let Some(value) = value else { continue };
            let node = match value {
                Scalar::None => None,
                Scalar::Bool(b) => Some(leaf(&[u8::from(b)])),
                Scalar::U64(n) if field.index == 26 => Some(quantity(n)),
                Scalar::U64(n) => Some(word(n)),
                Scalar::F64(bits) if f64::from_bits(bits).is_finite() => Some(word(bits)),
                _ => return Err(unsupported(field.name())),
            };
            set(
                field.index,
                if field.optional {
                    optional(node)
                } else {
                    node.ok_or(unsupported(field.name()))?
                },
            );
        }
        let times = read_times(self).map_err(|(name, _)| unsupported(name))?;
        for (index, t) in EXCHANGE_TIMES.into_iter().zip(times) {
            if let Some(t) = t {
                set(index, clock(t));
            }
        }
        let guards = read_guards(self).map_err(|(name, _)| unsupported(name))?;
        for (index, g) in EXCHANGE_BUCKET_GUARDS.into_iter().zip(guards.bucket) {
            if let Some(g) = g {
                set(index, guard(g));
            }
        }
        if let Some(g) = guards.err_dur {
            set(
                EXCHANGE_ERR_DUR_GUARD,
                group([
                    word(g.err_duration),
                    optional(g.first_err_time.map(clock)),
                    optional(g.last_err_time.map(clock)),
                ]),
            );
        }
        let auctions = read_gas_auctions(self).map_err(|(name, _)| unsupported(name))?;
        for (index, value) in EXCHANGE_GAS_AUCTIONS.into_iter().zip(auctions) {
            if let Some(value) = value {
                set(index, optional(value.map(auction)));
            }
        }
        let records = read_records(self).map_err(|(name, _)| unsupported(name))?;
        if let Some(users) = records.allowed_liquidators {
            set(7, restored_set(users.into_iter().map(|u| u.0)));
        }
        if let Some(p) = records.pvs {
            set(27, group([quantity(p.mptc), quantity(p.ptc)]));
        }
        if let Some(l) = records.default_hip3_limits {
            // Raw visitor 0x44e7560 puts daily_px_range fifth.
            set(
                42,
                group([
                    word(l.total_oi_cap2),
                    word(l.oi_sz_cap_per_perp),
                    word(l.max_transfer_ntl2),
                    word(l.max_under_initial_margin_transfer_ntl2),
                    word(l.daily_px_range.get()),
                    word(l.max_n_users_with_positions),
                ]),
            );
        }
        if let Some(addresses) = records.disabled_precompiles {
            set(44, restored_set(addresses.into_iter().map(|a| a.0)));
        }
        if let Some(n) = records.initial_usdc_evm_system_balance {
            set(47, quantity(n));
        }
        if let Some(h) = records.hil {
            let mode = match h.m {
                BackstopMode::E => 0,
                BackstopMode::X => 1,
                BackstopMode::D => 2,
            };
            set(
                51,
                group([
                    group([word(mode)]),
                    optional(h.half_life.map(word)),
                    word(h.max_slippage),
                    word(h.max_n_depositors),
                ]),
            );
        }
        if let Some(user) = records.pmi {
            set(54, optional(user.map(|u| leaf(&u.0))));
        }
        Ok(StateFileInputs {
            height,
            slots,
            locus,
        })
    }
}
