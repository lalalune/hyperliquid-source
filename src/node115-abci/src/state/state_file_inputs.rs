//! Partial root inputs from a #115 MessagePack checkpoint before startup rewrites.
//!
//! RE-012-i11358-pair23-A-named-inputs joins the Exchange map reader at
//! 0x2fd7260, the named writer at 0x5480950 and the raw slot visitors.
//! Additional fields without recovered readers use only the observed writer
//! forms. No absent field is silently replaced with a zero, nil or empty set.

use super::{
    named_checkpoint_typed::{
        LocusMisc, Restriction,
        controls::{
            AbstractionCounters, BucketCounter, ExchangeCounters, LiquidationCounters,
            UserAbstractionCounters,
        },
        exchange::ValidatorL1StreamTracker,
    },
    restore::{CheckpointPrefix as Prefix, CheckpointScalar as Number, DecoderInput},
    state_file::{EXCHANGE_FIELDS, LOCUS_FIELDS, Layout, StateFile},
    state_gas_auctions::{EXCHANGE_GAS_AUCTIONS, GasAuction, read_gas_auctions},
    state_guards::{BucketGuard, EXCHANGE_BUCKET_GUARDS, EXCHANGE_ERR_DUR_GUARD, read_guards},
    state_maps::{
        EXCHANGE_USER_MAPS, EvmUserState, ScheduledCancel, StakingLink, UserMap, UserMaps, Wei,
    },
    state_records::{BackstopMode, Value, read_records},
    state_scalars::{Cursor, EXCHANGE_SCALARS, Scalar, read_scalars},
    state_times::{EXCHANGE_TIMES, decode_time, read_times},
    state_trackers::{
        EXCHANGE_TRACKERS, Hyperliquidity, MultiSigSigners, OracleSnapshot, ReserveAccumulator,
        Spot, Trackers,
    },
    state_ust::{LOCUS_UST, Side, Ust},
    state_vaults::{VaultLockups, VaultRelationship, VaultStatus},
};
use crate::abci_hash::{
    Blake3Hasher, CaptureSlot, ROOT_CAPTURE_SLOT_COUNT, ReductionNode as Node, ReductionRow,
    blake3_hash, signature_tracker::PackedDateTime,
};
use node115_checkpoint_clock_text::time_producer::DateTime;
use std::collections::{BTreeMap, BTreeSet};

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

/// Destination stream matching the native #115 runners: created on first visit,
/// omitted when never visited.
struct Stream(Option<Blake3Hasher>);

impl Stream {
    fn new() -> Self {
        Self(None)
    }

    fn append(&mut self, bytes: &[u8]) {
        self.0
            .get_or_insert_with(Blake3Hasher::new)
            .update(bytes);
    }

    fn word(&mut self, value: u64) {
        self.append(&value.to_le_bytes());
    }

    fn time(&mut self, t: DateTime) {
        let packed = PackedDateTime {
            date: t.date.packed,
            secs: t.seconds_of_day,
            frac: t.nanoseconds,
        };
        self.append(&packed.leaf_bytes());
    }

    fn finish(self) -> Option<Node> {
        self.0.map(|s| Node::Leaf(s.finalize()))
    }
}

fn opt_group(children: impl IntoIterator<Item = Option<Node>>) -> Node {
    Node::Nested(
        children
            .into_iter()
            .enumerate()
            .filter_map(|(index, value)| {
                Some(ReductionRow {
                    index: index as u64,
                    value: value?,
                })
            })
            .collect(),
    )
}

fn with_unit(value: Option<Node>) -> Option<Node> {
    Some(opt_group([Some(value?), Some(leaf(&[]))]))
}

// #115 ring_maps::project: child 0 = key stream, child 1 = value subtree (both
// omitted when empty), child 2 = LE64 entry count.
fn project_user_map<T>(
    map: &UserMap<T>,
    values: impl FnOnce(std::collections::btree_map::Values<'_, super::state_records::User, T>) -> Node,
) -> Node {
    let mut keys = Stream::new();
    let val = if map.is_empty() {
        None
    } else {
        for user in map.keys() {
            keys.append(&user.0);
        }
        Some(values(map.values()))
    };
    opt_group([keys.finish(), val, Some(word(map.len() as u64))])
}

// Slot 19: #115 0x141b610 -> 0x141a8c0 (LE64 byte len + UTF-8 bytes; empty name
// still visits and contributes its LE64(0) length).
fn project_display_names(map: &UserMap<String>) -> Node {
    project_user_map(map, |entries| {
        let mut stream = Blake3Hasher::new();
        for name in entries {
            stream.update(&(name.len() as u64).to_le_bytes());
            if !name.is_empty() {
                stream.update(name.as_bytes());
            }
        }
        Node::Leaf(stream.finalize())
    })
}

// Slot 21: #115 0x3d38b00 & 0x4513370.
fn project_scheduled_cancel(map: &UserMap<ScheduledCancel>) -> Node {
    project_user_map(map, |entries| {
        let mut times = Stream::new();
        let mut markers = Stream::new();
        let mut counts = Stream::new();
        for sc in entries {
            if let Some(t) = sc.t {
                times.time(t);
            }
            markers.word(u64::from(sc.t.is_some()));
            counts.word(sc.n);
        }
        let option = opt_group([times.finish(), markers.finish()]);
        opt_group([Some(option), counts.finish()])
    })
}

// Slot 22: #115 0x3c6c140 + 0x45137f9 + 0x3916a90 + 0x39169d0 + BucketGuard.
fn project_hyperliquidity(h: &Hyperliquidity) -> Node {
    let count = h.spot_to_range.len() as u64;
    let mut keys = Stream::new();
    let mut outer = Stream::new();
    let mut amounts = Stream::new();
    let mut lengths = Stream::new();
    let mut inner = Stream::new();
    let mut selected = Stream::new();
    let mut raw = Stream::new();
    for (spot, range) in &h.spot_to_range {
        keys.word(spot.0);
        outer.word(u64::from(range.is_some()));
        let Some(range) = range else { continue };
        amounts.word(range.order_sz.0);
        lengths.word(range.points.len() as u64);
        for pt in &range.points {
            inner.word(u64::from(pt.o.is_some()));
            if let Some(o) = pt.o {
                selected.word(o);
            }
            raw.word(pt.p.0.get());
        }
    }
    let element = inner.finish().map(|tags| {
        opt_group([
            Some(opt_group([selected.finish(), Some(tags)])),
            with_unit(raw.finish()),
        ])
    });
    let payload = lengths.finish().map(|counts| {
        opt_group([
            with_unit(amounts.finish()),
            Some(opt_group([element, Some(counts)])),
        ])
    });
    let values = outer.finish().map(|tags| opt_group([payload, Some(tags)]));
    let map = opt_group([keys.finish(), values, Some(word(count))]);
    opt_group([Some(map), Some(guard(h.ensure_order_bucket_guard))])
}

// Slot 34: #115 0x3d27bd0 (g, t, bool flag, clock).
fn project_evm_user_state(map: &UserMap<EvmUserState>) -> Node {
    project_user_map(map, |entries| {
        let mut g = Stream::new();
        let mut t = Stream::new();
        let mut flags = Stream::new();
        let mut times = Stream::new();
        for e in entries {
            g.word(e.g);
            t.word(e.t);
            flags.append(&[u8::from(e.b)]);
            times.time(e.clock);
        }
        opt_group([g.finish(), t.finish(), flags.finish(), times.finish()])
    })
}

// Slot 35: #115 0x3d2a5f0 (single child 0 wrapping the ordered map).
fn project_multi_sig_tracker(map: &UserMap<MultiSigSigners>) -> Node {
    let inner = project_user_map(map, |entries| {
        let mut members = Stream::new();
        let mut counts = Stream::new();
        let mut words = Stream::new();
        for s in entries {
            for m in &s.authorized_users {
                members.append(&m.0);
            }
            counts.word(s.authorized_users.len() as u64);
            words.word(s.threshold);
        }
        let sets = opt_group([members.finish(), counts.finish()]);
        opt_group([Some(sets), words.finish()])
    });
    opt_group([Some(inner)])
}

// Slot 36: #115 0x3c69bc0 -> 0x430a160 -> 0x3d2afa0.
fn project_reserve_accumulators(map: &BTreeMap<Spot, ReserveAccumulator>) -> Node {
    let count = map.len() as u64;
    let mut keys = Stream::new();
    let mut first = Stream::new();
    let mut quantity = Stream::new();
    let mut scalar = Stream::new();
    let mut a = Stream::new();
    let mut b = Stream::new();
    let mut c = Stream::new();
    let mut last = Stream::new();
    let mut times = Stream::new();
    let mut tags = Stream::new();
    for (spot_key, acc) in map {
        keys.word(spot_key.0);
        first.word(acc.spot.0);
        quantity.word(acc.order_ntl.0);
        scalar.word(acc.max_px.0);
        a.word(acc.ema.num.0);
        b.word(acc.ema.denom.0);
        c.word(acc.ema.decay_duration.0);
        last.word(acc.ema.n_samples);
        if let Some(t) = acc.ema.last_sample_time {
            times.time(t);
        }
        tags.word(u64::from(acc.ema.last_sample_time.is_some()));
    }
    let values = tags.finish().map(|markers| {
        let opt = opt_group([times.finish(), Some(markers)]);
        let nested = opt_group([a.finish(), b.finish(), c.finish(), Some(opt), last.finish()]);
        opt_group([
            first.finish(),
            with_unit(quantity.finish()),
            scalar.finish(),
            Some(nested),
        ])
    });
    opt_group([keys.finish(), values, Some(word(count))])
}

// Slot 40: #115 0x472ea70 -> 0x4715460 (single child 0 wrapping the ordered map).
fn project_staking_link_tracker(map: &UserMap<StakingLink>) -> Node {
    let inner = project_user_map(map, |entries| {
        let mut payloads = [Stream::new(), Stream::new(), Stream::new()];
        let mut tags = Stream::new();
        for link in entries {
            let (tag, addr) = match link {
                StakingLink::Requested { staking_user } => (0usize, staking_user.0),
                StakingLink::TradingUser { staking_user } => (1usize, staking_user.0),
                StakingLink::StakingUser { trading_user } => (2usize, trading_user.0),
            };
            payloads[tag].append(&addr);
            tags.word(tag as u64);
        }
        let [p0, p1, p2] = payloads.map(Stream::finish);
        opt_group([p0, p1, p2, tags.finish()])
    });
    opt_group([Some(inner)])
}

// Slot 49: #115 0x4da2e60.
fn project_wei_remaining(map: &UserMap<Wei>) -> Node {
    project_user_map(map, |entries| {
        let mut amounts = Stream::new();
        for w in entries {
            amounts.word(w.0);
        }
        opt_group([amounts.finish(), Some(leaf(&[]))])
    })
}

// Slot 52: #115 0x57b9ea0 -> 0x4e1a9b0 -> 0x3d3eaf0 -> 0x391baa0.
fn project_oh(history: &[(DateTime, OracleSnapshot)]) -> Node {
    let count = history.len() as u64;
    let mut clocks = Stream::new();
    let mut lengths = Stream::new();
    let mut triples = Stream::new();
    let mut inner_clocks = Stream::new();
    let mut first = Stream::new();
    let mut second = Stream::new();
    for (outer_time, snapshot) in history {
        clocks.time(*outer_time);
        lengths.word(snapshot.pxs2.len() as u64);
        for triple in &snapshot.pxs2 {
            triples.word(3);
            for entry in triple {
                inner_clocks.time(entry.last_update_time);
                first.word(entry.px.0.get());
                second.word(entry.daily_px.0.get());
            }
        }
    }
    let element = triples.finish().map(|sizes| {
        let values = opt_group([
            inner_clocks.finish(),
            with_unit(first.finish()),
            with_unit(second.finish()),
        ]);
        opt_group([Some(values), Some(sizes)])
    });
    let rows = clocks
        .finish()
        .map(|times| opt_group([Some(times), Some(opt_group([element, lengths.finish()]))]));
    opt_group([rows, Some(word(count))])
}

// Locus child 4: #115 0x46a4900 -> 0x4307310 (file/insertion order).
fn project_locus_ust(ust: &Ust) -> Node {
    let count = ust.rows.len() as u64;
    let mut keys = Stream::new();
    let values = if ust.rows.is_empty() {
        None
    } else {
        let mut c0 = Stream::new();
        let mut c1 = Stream::new();
        let mut c2 = Stream::new();
        let mut c3 = Stream::new();
        let mut c4 = Stream::new();
        let mut c5 = Stream::new();
        let mut c6 = Stream::new();
        let mut c7 = Stream::new();
        let mut c8 = Stream::new();
        let mut c9_payload = Stream::new();
        let mut c9_tags = Stream::new();
        for (user, row) in &ust.rows {
            keys.append(&user.0);
            c0.word(row.ln.0);
            c1.word(row.upper_r);
            c2.append(&row.c.0.to_le_bytes());
            c3.append(&row.p.0.to_le_bytes());
            c4.time(row.t);
            c5.word(row.no);
            c6.append(&[u8::from(row.f.0)]);
            c7.word(row.r);
            c8.word(row.a as u64);
            match row.s {
                None => c9_tags.word(0),
                Some(side) => {
                    c9_payload.word(u64::from(matches!(side, Side::V)));
                    c9_tags.word(1);
                }
            }
        }
        Some(opt_group([
            c0.finish(),
            c1.finish(),
            c2.finish(),
            c3.finish(),
            c4.finish(),
            c5.finish(),
            c6.finish(),
            c7.finish(),
            Some(opt_group([c8.finish()])),
            Some(opt_group([
                c9_payload.finish().map(|bits| opt_group([Some(bits)])),
                c9_tags.finish(),
            ])),
        ]))
    };
    opt_group([keys.finish(), values, Some(word(count))])
}

fn decode_exact<T: Value>(bytes: &[u8]) -> Option<T> {
    let mut cursor = Cursor { bytes, at: 0 };
    let val = T::read(&mut cursor, None).ok()?;
    (cursor.at == bytes.len()).then_some(val)
}

fn append_str(stream: &mut Stream, text: &str) {
    stream.word(text.len() as u64);
    if !text.is_empty() {
        stream.append(text.as_bytes());
    }
}

// Slot 48: #115 0x3b84a10 -> 0x364cba0 (time before raw word, optional median, guard).
fn project_validator_l1_stream_tracker(t: &ValidatorL1StreamTracker) -> Node {
    let rfr = &t.risk_free_rate;
    let map = project_user_map(&rfr.values, |entries| {
        let mut times = Stream::new();
        let mut words = Stream::new();
        for lv in entries {
            times.time(lv.time);
            words.word(lv.value.0);
        }
        opt_group([times.finish(), words.finish()])
    });
    let child = opt_group([
        Some(map),
        Some(optional(rfr.median.map(|f| word(f.0)))),
        Some(guard(rfr.bucket)),
    ]);
    opt_group([Some(child)])
}

// Locus child 7 `uaR`: #115 0x3c52840 -> 0x4510ac0 -> 0x3b82f10.
fn project_locus_uar(map: &UserMap<BTreeSet<Restriction>>) -> Node {
    project_user_map(map, |entries| {
        let mut payloads = [Stream::new(), Stream::new(), Stream::new(), Stream::new()];
        let mut tags = Stream::new();
        let mut counts = Stream::new();
        for set in entries {
            for r in set {
                match *r {
                    Restriction::Perp(v) => {
                        payloads[0].word(v);
                        tags.word(0);
                    }
                    Restriction::Spot(v) => {
                        payloads[1].word(v);
                        tags.word(1);
                    }
                    Restriction::Token(v) => {
                        payloads[2].word(v);
                        tags.word(2);
                    }
                    Restriction::Pdi(v) => {
                        payloads[3].word(v);
                        tags.word(3);
                    }
                    Restriction::ActivateDexAbstraction => tags.word(4),
                    Restriction::ActivateUnifiedAccount => tags.word(5),
                    Restriction::AllBoleTokens => tags.word(6),
                }
            }
            counts.word(set.len() as u64);
        }
        let [p0, p1, p2, p3] = payloads.map(Stream::finish);
        let enums = tags.finish().map(|t| opt_group([p0, p1, p2, p3, Some(t)]));
        opt_group([enums, counts.finish()])
    })
}

fn project_liq_counters(g: &LiquidationCounters) -> Node {
    group([word(g.t), word(g.s), word(g.c), word(g.u), word(g.l)])
}

fn project_bucket_counter(b: &BucketCounter) -> Node {
    group([word(b.n), clock(b.t)])
}

fn project_abstraction_counters(ac: &AbstractionCounters) -> Node {
    group([
        word(ac.p),
        word(ac.m),
        word(ac.l),
        word(ac.l_upper),
        project_liq_counters(&ac.m_upper),
        project_liq_counters(&ac.b),
        project_liq_counters(&ac.c),
        project_bucket_counter(&ac.s),
        project_bucket_counter(&ac.t),
    ])
}

// Locus child 10 `ctr`: #115 0x3d2e000 -> 0x3b83280.
fn project_locus_ctr(c: &ExchangeCounters) -> Node {
    group([
        word(c.tn),
        word(c.vn),
        word(c.tc),
        word(c.sc),
        word(c.to),
        word(c.so),
        project_abstraction_counters(&c.ac),
        word(c.ad),
    ])
}

// Locus child 11 `uac`: #115 0x46a5870 -> 0x3b83280 (insertion order).
fn project_locus_uac(uac: &UserAbstractionCounters) -> Node {
    let count = uac.0.len() as u64;
    let mut keys = Stream::new();
    let values = if uac.0.is_empty() {
        None
    } else {
        let mut words: [Stream; 4] = std::array::from_fn(|_| Stream::new());
        let mut groups: [[Stream; 5]; 3] =
            std::array::from_fn(|_| std::array::from_fn(|_| Stream::new()));
        let mut stamps: [(Stream, Stream); 2] =
            std::array::from_fn(|_| (Stream::new(), Stream::new()));
        for (user, ac) in &uac.0 {
            keys.append(&user.0);
            for (s, v) in words.iter_mut().zip([ac.p, ac.m, ac.l, ac.l_upper]) {
                s.word(v);
            }
            for (gs, lc) in groups.iter_mut().zip([&ac.m_upper, &ac.b, &ac.c]) {
                for (s, v) in gs.iter_mut().zip([lc.t, lc.s, lc.c, lc.u, lc.l]) {
                    s.word(v);
                }
            }
            for ((ns, ts), bc) in stamps.iter_mut().zip([&ac.s, &ac.t]) {
                ns.word(bc.n);
                ts.time(bc.t);
            }
        }
        let w = words.into_iter().map(Stream::finish);
        let g = groups
            .into_iter()
            .map(|row| Some(opt_group(row.into_iter().map(Stream::finish))));
        let st = stamps
            .into_iter()
            .map(|(n, t)| Some(opt_group([n.finish(), t.finish()])));
        Some(opt_group(w.chain(g).chain(st)))
    };
    opt_group([keys.finish(), values, Some(word(count))])
}

// Locus child 12 `vlt`: #115 0x3c64570 -> 0x44e6290.
fn project_locus_vlt(map: &UserMap<VaultLockups>) -> Node {
    project_user_map(map, |entries| {
        let mut name = Stream::new();
        let mut description = Stream::new();
        let mut create_time = Stream::new();
        let mut vault_user = Stream::new();
        let mut leader = Stream::new();
        let mut f_keys = Stream::new();
        let mut f_ownership = Stream::new();
        let mut f_shares = Stream::new();
        let mut f_ledger = Stream::new();
        let mut f_entry = Stream::new();
        let mut f_deposit = Stream::new();
        let mut f_counts = Stream::new();
        let mut commission = Stream::new();
        let mut is_closed = Stream::new();
        let mut lockup = Stream::new();
        let mut allow_deposits = Stream::new();
        let mut rel_members = Stream::new();
        let mut rel_counts = Stream::new();
        let mut rel_parents = false;
        let mut rel_tags = Stream::new();
        let mut always_close = Stream::new();
        let mut status = Stream::new();

        for v in entries {
            append_str(&mut name, &v.name);
            append_str(&mut description, &v.description);
            create_time.time(v.create_time);
            vault_user.append(&v.vault_user.0);
            leader.append(&v.leader.0);
            for (fu, fc) in &v.user_states {
                f_keys.append(&fu.0);
                f_ownership.word(fc.ownership.fraction.0);
                f_shares.word(fc.ownership.basis.0);
                f_ledger.append(&fc.net_ledger_change.0.to_le_bytes());
                f_entry.time(fc.vault_entry_time);
                f_deposit.time(fc.last_deposit_time);
            }
            f_counts.word(v.user_states.len() as u64);
            commission.word(v.leader_commission.0);
            is_closed.append(&[u8::from(v.is_closed)]);
            lockup.word(v.lockup_duration.0);
            allow_deposits.append(&[u8::from(v.allow_deposits)]);
            match &v.relationship {
                VaultRelationship::Normal => rel_tags.word(0),
                VaultRelationship::Child => rel_tags.word(1),
                VaultRelationship::Parent { child_addresses } => {
                    for c in child_addresses {
                        rel_members.append(&c.0);
                    }
                    rel_counts.word(child_addresses.len() as u64);
                    rel_parents = true;
                    rel_tags.word(2);
                }
            }
            always_close.append(&[u8::from(v.always_close_on_withdraw)]);
            status.word(match v.status {
                VaultStatus::D => 0,
                VaultStatus::U => 1,
            });
        }

        let fk = f_keys.finish();
        let fv = fk.is_some().then(|| {
            opt_group([
                Some(opt_group([
                    f_ownership.finish(),
                    with_unit(f_shares.finish()),
                ])),
                with_unit(f_ledger.finish()),
                f_entry.finish(),
                f_deposit.finish(),
            ])
        });
        let followers = opt_group([fk, fv, f_counts.finish()]);
        let rel_set = rel_parents.then(|| opt_group([rel_members.finish(), rel_counts.finish()]));
        let relationship = opt_group([rel_set, rel_tags.finish()]);

        opt_group([
            name.finish(),
            description.finish(),
            create_time.finish(),
            vault_user.finish(),
            leader.finish(),
            Some(followers),
            commission.finish(),
            is_closed.finish(),
            lockup.finish(),
            allow_deposits.finish(),
            Some(relationship),
            always_close.finish(),
            Some(opt_group([status.finish()])),
        ])
    })
}

// Locus child 15 `msc`: #115 0x3d24cb0 -> 0x3c57ad0.
fn project_locus_msc(m: &LocusMisc) -> Node {
    let uts = project_user_map(&m.uts, |entries| {
        let mut s = Stream::new();
        for &v in entries {
            s.word(v);
        }
        s.finish().expect("non-empty uts map")
    });
    group([
        word(m.apw.0),
        leaf(&[u8::from(m.ape)]),
        leaf(&[u8::from(m.tse)]),
        word(m.mts),
        word(m.nts),
        uts,
        leaf(&[u8::from(m.scri)]),
    ])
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

    /// Extended projection covering the 32 base Exchange slots + 10 additional
    /// recovered Exchange slots (19, 21, 22, 34, 35, 36, 40, 48, 49, 52 => 42/59)
    /// and the 6 base Locus children + 6 additional Locus children
    /// (4 `ust`, 7 `uaR`, 10 `ctr`, 11 `uac`, 12 `vlt`, 15 `msc` => 12/16).
    ///
    /// Absent fields remain `None` (never synthesized as empty). Any present
    /// field with an invalid encoding or trailing bytes fails closed with
    /// [`InputError::UnsupportedField`].
    pub fn root_inputs_extended(&self) -> Result<StateFileInputs, InputError> {
        use InputError::UnsupportedField as unsupported;
        let mut out = self.root_inputs()?;

        let mut user_maps = UserMaps::default();
        for index in EXCHANGE_USER_MAPS {
            let Some(bytes) = self.exchange.fields[index] else {
                continue;
            };
            let used = user_maps
                .set(index, bytes)
                .map_err(|_| unsupported(EXCHANGE_FIELDS[index]))?;
            if used != bytes.len() {
                return Err(unsupported(EXCHANGE_FIELDS[index]));
            }
        }
        if let Some(map) = &user_maps.user_to_display_name {
            out.slots[19] = Some(CaptureSlot::Value(project_display_names(map)));
        }
        if let Some(map) = &user_maps.user_to_scheduled_cancel {
            out.slots[21] = Some(CaptureSlot::Value(project_scheduled_cancel(map)));
        }
        if let Some(map) = &user_maps.user_to_evm_state {
            out.slots[34] = Some(CaptureSlot::Value(project_evm_user_state(map)));
        }
        if let Some(map) = &user_maps.staking_link_tracker {
            out.slots[40] = Some(CaptureSlot::Value(project_staking_link_tracker(map)));
        }
        if let Some(map) = &user_maps.user_to_evm_to_l1_wei_remaining {
            out.slots[49] = Some(CaptureSlot::Value(project_wei_remaining(map)));
        }

        let mut trackers = Trackers::default();
        for index in EXCHANGE_TRACKERS {
            let Some(bytes) = self.exchange.fields[index] else {
                continue;
            };
            let used = trackers
                .set(index, bytes)
                .map_err(|_| unsupported(EXCHANGE_FIELDS[index]))?;
            if used != bytes.len() {
                return Err(unsupported(EXCHANGE_FIELDS[index]));
            }
        }
        if let Some(h) = &trackers.hyperliquidity {
            out.slots[22] = Some(CaptureSlot::Value(project_hyperliquidity(h)));
        }
        if let Some(map) = &trackers.multi_sig_tracker {
            out.slots[35] = Some(CaptureSlot::Value(project_multi_sig_tracker(map)));
        }
        if let Some(map) = &trackers.reserve_accumulators {
            out.slots[36] = Some(CaptureSlot::Value(project_reserve_accumulators(map)));
        }
        if let Some(oh) = &trackers.oh {
            out.slots[52] = Some(CaptureSlot::Value(project_oh(oh)));
        }
        if let Some(bytes) = self.exchange.fields[48] {
            let tracker: ValidatorL1StreamTracker =
                decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[48]))?;
            out.slots[48] = Some(CaptureSlot::Value(project_validator_l1_stream_tracker(
                &tracker,
            )));
        }

        if let Some(bytes) = self.locus.fields[LOCUS_UST] {
            let (ust, used) =
                Ust::decode(bytes).map_err(|_| unsupported(LOCUS_FIELDS[LOCUS_UST]))?;
            if used != bytes.len() {
                return Err(unsupported(LOCUS_FIELDS[LOCUS_UST]));
            }
            out.locus[LOCUS_UST] = Some(project_locus_ust(&ust));
        }
        if let Some(bytes) = self.locus.fields[7] {
            let uar: UserMap<BTreeSet<Restriction>> =
                decode_exact(bytes).ok_or(unsupported(LOCUS_FIELDS[7]))?;
            out.locus[7] = Some(project_locus_uar(&uar));
        }
        if let Some(bytes) = self.locus.fields[10] {
            let ctr: ExchangeCounters =
                decode_exact(bytes).ok_or(unsupported(LOCUS_FIELDS[10]))?;
            out.locus[10] = Some(project_locus_ctr(&ctr));
        }
        if let Some(bytes) = self.locus.fields[11] {
            let uac: UserAbstractionCounters =
                decode_exact(bytes).ok_or(unsupported(LOCUS_FIELDS[11]))?;
            out.locus[11] = Some(project_locus_uac(&uac));
        }
        if let Some(bytes) = self.locus.fields[12] {
            let vlt: UserMap<VaultLockups> =
                decode_exact(bytes).ok_or(unsupported(LOCUS_FIELDS[12]))?;
            out.locus[12] = Some(project_locus_vlt(&vlt));
        }
        if let Some(bytes) = self.locus.fields[15] {
            let msc: LocusMisc = decode_exact(bytes).ok_or(unsupported(LOCUS_FIELDS[15]))?;
            out.locus[15] = Some(project_locus_msc(&msc));
        }

        Ok(out)
    }
}
