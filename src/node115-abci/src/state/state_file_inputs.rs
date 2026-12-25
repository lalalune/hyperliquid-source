//! Partial root inputs from a #115 MessagePack checkpoint before startup rewrites.
//!
//! RE-012-i11358-pair23-A-named-inputs joins the Exchange map reader at
//! 0x2fd7260, the named writer at 0x5480950 and the raw slot visitors.
//! Additional fields without recovered readers use only the observed writer
//! forms. No absent field is silently replaced with a zero, nil or empty set.

use super::{
    named_checkpoint_typed::{
        LocusMisc, Restriction,
        bridge::Bridge2,
        clearing::Clearinghouses,
        controls::{
            AbstractionCounters, BucketCounter, ExchangeCounters, LiquidationCounters,
            UserAbstractionCounters,
        },
        exchange::{
            AgentTracker, Side as TwapSide, SpotTwapTracker, SubAccountTracker, TwapSchedule,
            ValidatorL1StreamTracker,
        },
        exchange_misc,
        fees::{BolePool, BucketLimits, FeeDate, FeeRates, FeeTracker},
        hyper::HyperEvm,
        perp::PerpDexs,
        spot::Books,
        spot_clearing::SpotClearinghouse,
        stake::{CStaking, EpochState, Staking},
        timers::{ActionDelayer, NodeIp, PriorityTracker},
        vote_trackers::{HashSignatureTracker, Quorum, ValidatorL1VoteTracker, Vtg},
    },
    restore::{CheckpointPrefix as Prefix, CheckpointScalar as Number, DecoderInput},
    state_file::{EXCHANGE_FIELDS, LOCUS_FIELDS, Layout, StateFile},
    state_file_inputs_books::{project_perp_dexs, project_spot_books},
    state_file_inputs_delayer::project_action_delayer,
    state_file_inputs_exchange::{project_bridge2, project_c_staking},
    state_file_inputs_locus::{project_locus_cls, project_locus_scl},
    state_file_inputs_votes::{project_hyper_evm, project_validator_l1_vote_tracker},
    state_file_inputs_vtg::project_vtg,
    state_gas_auctions::{EXCHANGE_GAS_AUCTIONS, GasAuction, read_gas_auctions},
    state_guards::{BucketGuard, EXCHANGE_BUCKET_GUARDS, EXCHANGE_ERR_DUR_GUARD, read_guards},
    state_maps::{
        EXCHANGE_USER_MAPS, EvmUserState, ScheduledCancel, StakingLink, UserMap, UserMaps, Wei,
    },
    state_records::{BackstopMode, User, Value, read_records},
    state_scalars::{Cursor, EXCHANGE_SCALARS, Scalar, read_scalars},
    state_times::{EXCHANGE_TIMES, decode_time, read_times},
    state_trackers::{
        EXCHANGE_TRACKERS, Hyperliquidity, MultiSigSigners, OracleSnapshot, ReserveAccumulator,
        Spot, Trackers,
    },
    state_ust::{LOCUS_UST, Side, Ust},
    state_vaults::{VaultLockups, VaultRelationship, VaultStatus},
};
use crate::{
    abci_hash::{
        Blake3Hasher, CaptureSlot, ROOT_CAPTURE_SLOT_COUNT, ReductionNode as Node, ReductionRow,
        blake3_hash,
        signature_tracker::{
            HeightRecord, PackedDateTime, QuorumRecord, RecordState, SignatureSet,
            SignatureTrackerRootInput, reduce_signature_tracker,
        },
    },
    lt_hash::LtHashes,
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

fn project_clock_and_address<'a>(
    pairs: impl Iterator<Item = (Option<DateTime>, [u8; 20])>,
) -> [Option<Node>; 2] {
    let mut times = Stream::new();
    let mut tags = Stream::new();
    let mut addresses = Stream::new();
    for (time, addr) in pairs {
        if let Some(t) = time {
            times.time(t);
        }
        tags.word(u64::from(time.is_some()));
        addresses.append(&addr);
    }
    [
        tags.finish().map(|t| opt_group([times.finish(), Some(t)])),
        addresses.finish(),
    ]
}

// Slot 3: #115 0x3d25960 (five insertion-ordered dense tables).
fn project_agent_tracker(t: &AgentTracker) -> Node {
    let seq_table = |keys_iter: Vec<[u8; 20]>, values: Option<Node>| {
        let len = keys_iter.len() as u64;
        let mut keys = Stream::new();
        for k in keys_iter {
            keys.append(&k);
        }
        opt_group([keys.finish(), values, Some(word(len))])
    };

    let a_vals = (!t.user_to_main_agent.0.is_empty()).then(|| {
        opt_group(project_clock_and_address(
            t.user_to_main_agent
                .0
                .iter()
                .map(|(_, ma)| (ma.valid_until, ma.address.0)),
        ))
    });
    let a = seq_table(
        t.user_to_main_agent.0.iter().map(|(u, _)| u.0).collect(),
        a_vals,
    );

    let b_vals = (!t.user_to_extra_agents.0.is_empty()).then(|| {
        let mut counts = Stream::new();
        let mut names = Stream::new();
        let mut pairs = Vec::new();
        for (_, list) in &t.user_to_extra_agents.0 {
            counts.word(list.len() as u64);
            for ea in list {
                append_str(&mut names, &ea.name);
                pairs.push((ea.valid_until, ea.address.0));
            }
        }
        let payload = names.finish().map(|ns| {
            let [clocks, addrs] = project_clock_and_address(pairs.into_iter());
            opt_group([Some(ns), clocks, addrs])
        });
        opt_group([payload, counts.finish()])
    });
    let b = seq_table(
        t.user_to_extra_agents.0.iter().map(|(u, _)| u.0).collect(),
        b_vals,
    );

    let c_vals = (!t.agent_to_user.0.is_empty()).then(|| {
        let mut addrs = Stream::new();
        for (_, u) in &t.agent_to_user.0 {
            addrs.append(&u.0);
        }
        addrs.finish().expect("non-empty agent_to_user")
    });
    let c = seq_table(t.agent_to_user.0.iter().map(|(u, _)| u.0).collect(), c_vals);

    let d_vals = (!t.address_to_nonce_set.0.is_empty()).then(|| {
        let mut words = Stream::new();
        let mut counts = Stream::new();
        for (_, set) in &t.address_to_nonce_set.0 {
            for &n in set {
                words.word(n);
            }
            counts.word(set.len() as u64);
        }
        opt_group([words.finish(), counts.finish()])
    });
    let d = seq_table(
        t.address_to_nonce_set.0.iter().map(|(u, _)| u.0).collect(),
        d_vals,
    );

    let e_vals = (!t.user_to_pending_agent_removals.0.is_empty()).then(|| {
        let mut addrs = Stream::new();
        let mut clocks = Stream::new();
        let mut counts = Stream::new();
        for (_, pr) in &t.user_to_pending_agent_removals.0 {
            for (u, tm) in &pr.0 {
                addrs.append(&u.0);
                clocks.time(*tm);
            }
            counts.word(pr.0.len() as u64);
        }
        let members = addrs.finish().map(|a| opt_group([Some(a), clocks.finish()]));
        opt_group([members, counts.finish()])
    });
    let e = seq_table(
        t.user_to_pending_agent_removals
            .0
            .iter()
            .map(|(u, _)| u.0)
            .collect(),
        e_vals,
    );

    opt_group([Some(a), Some(b), Some(c), Some(d), Some(e)])
}

// Slot 6: #115 sub_accounts.rs (two insertion-ordered dense tables).
fn project_sub_account_tracker(t: &SubAccountTracker) -> Node {
    let mut a_keys = Stream::new();
    let mut a_counts = Stream::new();
    let mut a_names = Stream::new();
    let mut a_left = Stream::new();
    let mut a_right = Stream::new();
    for (u, list) in &t.user_to_sub_accounts.0 {
        a_keys.append(&u.0);
        a_counts.word(list.len() as u64);
        for sa in list {
            append_str(&mut a_names, &sa.name);
            a_left.append(&sa.sub_account.0);
            a_right.append(&sa.master.0);
        }
    }
    let a_records = a_names
        .finish()
        .map(|s| opt_group([Some(s), a_left.finish(), a_right.finish()]));
    let a_vectors = a_counts.finish().map(|n| opt_group([a_records, Some(n)]));
    let a = opt_group([
        a_keys.finish(),
        a_vectors,
        Some(word(t.user_to_sub_accounts.0.len() as u64)),
    ]);

    let mut b_keys = Stream::new();
    let mut b_vals = Stream::new();
    for (sub, master) in &t.sub_account_to_master.0 {
        b_keys.append(&sub.0);
        b_vals.append(&master.0);
    }
    let b = opt_group([
        b_keys.finish(),
        b_vals.finish(),
        Some(word(t.sub_account_to_master.0.len() as u64)),
    ]);

    opt_group([Some(a), Some(b)])
}

fn project_twap_common<'a>(schedules: impl Iterator<Item = &'a TwapSchedule<Spot>>) -> Node {
    let mut r = Stream::new();
    let mut upper_r = Stream::new();
    let mut asset = Stream::new();
    let mut side = Stream::new();
    let mut size = Stream::new();
    let mut duration = Stream::new();
    let mut sp_payload = Stream::new();
    let mut sp_tags = Stream::new();
    for s in schedules {
        r.append(&[u8::from(s.r)]);
        upper_r.append(&[u8::from(s.upper_r)]);
        asset.word(s.asset.0);
        // #115 Side::Bid ("B") = 0, Side::Ask ("A") = 1 (RE-006-node115-orderbook-twap-writers).
        side.word(match s.side {
            TwapSide::B => 0,
            TwapSide::A => 1,
        });
        size.word(s.size.0);
        duration.word(s.duration.0);
        if let Some(px) = s.sp {
            sp_payload.word(px.0.get());
        }
        sp_tags.word(u64::from(s.sp.is_some()));
    }
    opt_group([
        r.finish(),
        upper_r.finish(),
        asset.finish(),
        Some(opt_group([side.finish()])),
        with_unit(size.finish()),
        duration.finish(),
        Some(opt_group([with_unit(sp_payload.finish()), sp_tags.finish()])),
    ])
}

// Slot 18: #115 spot_twap.rs (running heap + two nested UserMap<BTreeMap<u64, _>>).
fn project_spot_twap_tracker(t: &SpotTwapTracker) -> Node {
    let mut h_clocks = Stream::new();
    let mut h_addrs = Stream::new();
    let mut h_words = Stream::new();
    for item in &t.running_heap.0 {
        h_clocks.time(item.next_slice_time);
        h_addrs.append(&item.user.0);
        h_words.word(item.twap_id);
    }
    let h_vals = h_clocks
        .finish()
        .map(|ts| opt_group([Some(ts), h_addrs.finish(), h_words.finish()]));
    let queue = opt_group([h_vals, Some(word(t.running_heap.0.len() as u64))]);

    let first = {
        let mut keys = Stream::new();
        let mut ids = Stream::new();
        let mut lengths = Stream::new();
        let mut rows = Vec::new();
        for (owner, inner) in &t.user_to_id_to_state {
            keys.append(&owner.0);
            lengths.word(inner.len() as u64);
            for (&id, st) in inner {
                ids.word(id);
                rows.push(st);
            }
        }
        let inner_node = (!rows.is_empty()).then(|| {
            let mut users = Stream::new();
            let mut ts = Stream::new();
            let mut clocks = Stream::new();
            let mut e_sz = Stream::new();
            let mut upper_e = Stream::new();
            let mut upper_s = Stream::new();
            for st in &rows {
                users.append(&st.user.0);
                ts.word(st.t);
                clocks.time(st.next_slice_time);
                e_sz.word(st.e.0);
                upper_e.word(st.upper_e.0);
                upper_s.word(st.upper_s);
            }
            opt_group([
                users.finish(),
                Some(project_twap_common(rows.iter().map(|s| &s.schedule))),
                ts.finish(),
                clocks.finish(),
                with_unit(e_sz.finish()),
                with_unit(upper_e.finish()),
                upper_s.finish(),
            ])
        });
        let maps = lengths
            .finish()
            .map(|c| opt_group([ids.finish(), inner_node, Some(c)]));
        opt_group([
            keys.finish(),
            maps,
            Some(word(t.user_to_id_to_state.len() as u64)),
        ])
    };

    let second = {
        let mut keys = Stream::new();
        let mut ids = Stream::new();
        let mut lengths = Stream::new();
        let mut rows = Vec::new();
        for (owner, inner) in &t.user_to_id_to_waiting {
            keys.append(&owner.0);
            lengths.word(inner.len() as u64);
            for (&id, wt) in inner {
                ids.word(id);
                rows.push(wt);
            }
        }
        let inner_node = (!rows.is_empty()).then(|| {
            let mut users = Stream::new();
            let mut trig_a = Stream::new();
            let mut trig_p = Stream::new();
            let mut upper_t = Stream::new();
            for wt in &rows {
                users.append(&wt.user.0);
                trig_a.append(&[u8::from(wt.trigger.a)]);
                trig_p.word(wt.trigger.price.0.get());
                upper_t.word(wt.upper_t);
            }
            let pair = opt_group([trig_a.finish(), with_unit(trig_p.finish())]);
            opt_group([
                users.finish(),
                Some(pair),
                Some(project_twap_common(rows.iter().map(|w| &w.schedule))),
                upper_t.finish(),
            ])
        });
        let maps = lengths
            .finish()
            .map(|c| opt_group([ids.finish(), inner_node, Some(c)]));
        opt_group([
            keys.finish(),
            maps,
            Some(word(t.user_to_id_to_waiting.len() as u64)),
        ])
    };

    opt_group([Some(queue), Some(first), Some(second)])
}

// Slots 56 & 57: #115 0x5ad0690 / 0x5ad07c0 via reduce_signature_tracker.
fn project_hash_signature_tracker(t: &HashSignatureTracker) -> Node {
    let heights = t
        .tracker
        .i
        .iter()
        .map(|(&h, hs)| {
            let state = match hs.qst {
                Quorum::Resolved(d) => RecordState::Digest(d.0),
                Quorum::Unresolved => RecordState::Unresolved,
            };
            let votes = hs
                .vts
                .iter()
                .map(|(d, ss)| {
                    (
                        d.0,
                        SignatureSet {
                            keyed: ss.vks.iter().map(|(k, sig)| (k.0, sig.clone())).collect(),
                            by_address: ss.hvs.iter().map(|(u, sig)| (u.0, sig.clone())).collect(),
                        },
                    )
                })
                .collect();
            (h, HeightRecord { state, votes })
        })
        .collect();
    let quorum_records = t
        .qrs
        .iter()
        .map(|(height, qr)| QuorumRecord {
            height: *height,
            digest: qr.h.0,
            first: qr.a.iter().map(|(u, sig)| (u.0, sig.clone())).collect(),
            second: qr.b.iter().map(|(u, sig)| (u.0, sig.clone())).collect(),
        })
        .collect();
    let height_times = t
        .htm
        .iter()
        .map(|(&h, ht)| {
            (
                h,
                PackedDateTime {
                    date: ht.t.date.packed,
                    secs: ht.t.seconds_of_day,
                    frac: ht.t.nanoseconds,
                },
            )
        })
        .collect();
    let input = SignatureTrackerRootInput {
        name: t.tracker.name.as_bytes().to_vec(),
        hsc_bits: [t.tracker.hsc.q.0, t.tracker.hsc.i.0],
        heights,
        quorum_records,
        highest_quorum_height: t.highest_quorum_height,
        height_times,
        adu_bits: t.adu.0,
        h_flag: u8::from(t.h.q),
        h_digest: t.h.l.map(|d| d.0),
    };
    reduce_signature_tracker(&input)
}

fn packed_naive(t: exchange_misc::NaiveDateTime115) -> PackedDateTime {
    PackedDateTime {
        date: t.packed_date as i32,
        secs: t.secs,
        frac: t.nanos,
    }
}

// Slot 58: #115 0x3d25f00 (ExchangeMisc, 12 children).
fn project_exchange_misc(m: &exchange_misc::ExchangeMisc) -> Node {
    let first = {
        let mut keys = Stream::new();
        let mut words = Stream::new();
        let mut tags = Stream::new();
        for (addr, &(val, kind)) in &m.uta {
            keys.append(addr);
            words.word(val);
            tags.word(kind as u64);
        }
        let vals = words
            .finish()
            .map(|w| opt_group([Some(w), Some(opt_group([tags.finish()]))]));
        opt_group([keys.finish(), vals, Some(word(m.uta.len() as u64))])
    };

    let array = {
        let mut counts = Stream::new();
        let mut left = Stream::new();
        let mut right = Stream::new();
        for bucket in &m.mou.updates {
            counts.word(bucket.len() as u64);
            for &(k, px) in bucket {
                left.word(k);
                right.word(px.raw());
            }
        }
        let pairs = left
            .finish()
            .map(|l| opt_group([Some(l), with_unit(right.finish())]));
        let sequence = opt_group([pairs, counts.finish()]);
        let arr = opt_group([Some(sequence), Some(word(3))]);
        let kind = opt_group([Some(word(m.mou.source as u64))]);
        opt_group([Some(arr), Some(kind)])
    };

    let float = optional(m.sgd.map(|d| word(d.to_bits())));
    let pair = group([word(m.sog.last_bucket), word(m.sog.bucket_millis.get())]);
    let setting = optional(
        m.i.map(|(n, f)| group([word(n), leaf(&[u8::from(f)])])),
    );
    let pmc = leaf(&packed_naive(m.pmc).leaf_bytes());
    let set = restored_set(m.sre.iter().copied());

    let second = {
        let mut keys = Stream::new();
        let mut addrs = Stream::new();
        let mut tags = Stream::new();
        let mut times = Stream::new();
        for (addr, rep) in &m.vpv {
            keys.append(addr);
            times.append(&packed_naive(rep.time).leaf_bytes());
            if let Some(v) = rep.version {
                addrs.append(&v);
                tags.word(1);
            } else {
                tags.word(0);
            }
        }
        let vals = times.finish().map(|t| {
            let owners = opt_group([addrs.finish(), tags.finish()]);
            opt_group([Some(owners), Some(t)])
        });
        opt_group([keys.finish(), vals, Some(word(m.vpv.len() as u64))])
    };

    group([
        first,
        array,
        float,
        pair,
        leaf(&[u8::from(m.tde)]),
        leaf(&[u8::from(m.tce)]),
        setting,
        word(m.mtpt),
        pmc,
        set,
        second,
        word(m.aci.get()),
    ])
}

fn project_staking_clocked(states: &[&EpochState]) -> Node {
    let mut keys = Stream::new();
    let mut counts = Stream::new();
    let mut clocks = Stream::new();
    let mut entries = Vec::new();
    for state in states {
        counts.word(state.validator_states.len() as u64);
        for (k, vs) in &state.validator_states {
            keys.append(&k.0);
            entries.push(vs);
        }
        clocks.time(state.start_time);
    }
    let values = (!entries.is_empty()).then(|| {
        let mut d_keys = Stream::new();
        let mut d_words = Stream::new();
        let mut d_counts = Stream::new();
        let mut first = Stream::new();
        let mut second = Stream::new();
        for vs in &entries {
            d_counts.word(vs.delegations.len() as u64);
            for (u, w) in &vs.delegations {
                d_keys.append(&u.0);
                d_words.word(w.0);
            }
            first.append(&vs.hot_user.0);
            second.append(&vs.cold_user.0);
        }
        let inner = opt_group([d_keys.finish(), d_words.finish(), d_counts.finish()]);
        opt_group([Some(inner), first.finish(), second.finish()])
    });
    let map = opt_group([keys.finish(), values, counts.finish()]);
    opt_group([Some(map), clocks.finish()])
}

// Slot 9: #115 staking.rs (epoch_states, active_epoch, cur_epoch_state, cur_epoch, duration, allowed_validators).
fn project_staking(s: &Staking) -> Node {
    let mut keys = Stream::new();
    let mut states = Vec::new();
    for (&epoch, state) in &s.epoch_states {
        keys.word(epoch);
        states.push(state);
    }
    let clocks = (!states.is_empty()).then(|| project_staking_clocked(&states));
    let outer = opt_group([keys.finish(), clocks, Some(word(states.len() as u64))]);
    let one = project_staking_clocked(&[&s.cur_epoch_state]);
    let mut members = Stream::new();
    for k in &s.allowed_validators {
        members.append(&k.0);
    }
    let set = opt_group([
        members.finish(),
        Some(word(s.allowed_validators.len() as u64)),
    ]);
    group([
        outer,
        word(s.active_epoch),
        one,
        word(s.cur_epoch),
        word(s.epoch_duration_seconds.0.get()),
        set,
    ])
}

fn project_packed_ips(ips: impl Iterator<Item = Option<NodeIp>>) -> Node {
    let mut tags = Stream::new();
    let mut data = Stream::new();
    let mut zeros = Stream::new();
    for ip in ips {
        match ip {
            None => tags.word(0),
            Some(NodeIp(octets)) => {
                tags.word(1);
                data.append(&octets);
                zeros.word(0);
            }
        }
    }
    let payload = data.finish().map(|d| opt_group([Some(d), zeros.finish()]));
    opt_group([payload, tags.finish()])
}

// Slot 53: #115 pt.rs (gpa, gpc, pgp, prp, mdb).
fn project_priority_tracker(t: &PriorityTracker) -> Node {
    let values = match &t.gpa {
        None => optional(None),
        Some(list) => {
            let records = (!list.is_empty()).then(|| {
                let mut a = Stream::new();
                let mut b = Stream::new();
                let mut c = Stream::new();
                let mut d = Stream::new();
                let mut e = Stream::new();
                let mut f = Stream::new();
                let mut end_tags = Stream::new();
                let mut end_data = Stream::new();
                for row in list {
                    let g = &row.auction.0;
                    a.word(g.bucket_guard.last_bucket);
                    b.word(g.bucket_guard.bucket_millis.get());
                    c.word(g.start_gas_wei);
                    d.word(g.token);
                    e.word(g.initial_gas_to_last_auction_gas_ratio.get());
                    f.word(g.min_gas);
                    end_tags.word(u64::from(g.end_gas_wei.is_some()));
                    if let Some(end_wei) = g.end_gas_wei {
                        end_data.word(end_wei);
                    }
                }
                let pair = opt_group([a.finish(), b.finish()]);
                let amount = opt_group([with_unit(end_data.finish()), end_tags.finish()]);
                let main = opt_group([
                    Some(pair),
                    with_unit(c.finish()),
                    Some(amount),
                    d.finish(),
                    e.finish(),
                    with_unit(f.finish()),
                ]);
                let cw = project_packed_ips(list.iter().map(|r| r.cw));
                let pw = project_packed_ips(list.iter().map(|r| r.pw));
                opt_group([Some(main), Some(cw), Some(pw)])
            });
            optional(Some(opt_group([records, Some(word(list.len() as u64))])))
        }
    };
    let wrapped = opt_group([Some(word(t.gpc.gm))]);
    let map = {
        let mut keys = Stream::new();
        let mut c0 = Stream::new();
        let mut c1 = Stream::new();
        let mut c2 = Stream::new();
        let mut c3 = Stream::new();
        for (u, p) in &t.pgp.0 {
            keys.append(&u.0);
            c0.word(p.w.0);
            c1.word(p.u.0);
            c2.append(&p.upper_c.0.to_le_bytes());
            c3.append(&p.upper_p.0.to_le_bytes());
        }
        let vals = (!t.pgp.0.is_empty()).then(|| {
            opt_group([
                with_unit(c0.finish()),
                with_unit(c1.finish()),
                with_unit(c2.finish()),
                with_unit(c3.finish()),
            ])
        });
        opt_group([keys.finish(), vals, Some(word(t.pgp.0.len() as u64))])
    };
    let prp = &t.prp;
    let config = group([
        word(prp.d.0),
        word(prp.upper_d.0),
        word(prp.r.0),
        optional(prp.b.map(|s| word(s.0))),
        leaf(&[u8::from(prp.a)]),
        optional(prp.upper_a.map(|s| word(s.0))),
    ]);
    let amount = with_unit(Some(word(t.mdb.0))).expect("mdb present");
    group([values, wrapped, map, config, amount])
}

/// 0x141bdb0: packed chrono date (year << 13 | ordinal << 4 | flags) as LE32
/// day number from the Common Era (day 1 = 0001-01-01).
fn days_from_ce(packed: u32) -> i32 {
    let mut year = i64::from(packed as i32 >> 13) - 1;
    let ordinal = i64::from((packed >> 4) & 0x1ff);
    let mut days = 0i64;
    if year < 0 {
        let cycles = 1 + (-year) / 400;
        year += cycles * 400;
        days -= cycles * 146_097;
    }
    let hundreds = year / 100;
    (days + ((year * 1461) >> 2) - hundreds + (hundreds >> 2) + ordinal) as i32
}

pub(super) fn path_at(path: &[u64], index: u64) -> Vec<u64> {
    let mut p = path.to_vec();
    p.push(index);
    p
}

/// Path-indexed leaf streams matching `#115` compact visitors.
#[derive(Default)]
pub(super) struct Sink {
    streams: BTreeMap<Vec<u64>, Stream>,
    empty_branches: BTreeSet<Vec<u64>>,
}

impl Sink {
    pub(super) fn put(&mut self, path: &[u64], bytes: &[u8]) {
        self.streams
            .entry(path.to_vec())
            .or_insert_with(Stream::new)
            .append(bytes);
    }

    pub(super) fn empty_branch(&mut self, path: &[u64]) {
        self.empty_branches.insert(path.to_vec());
    }

    pub(super) fn word(&mut self, path: &[u64], val: u64) {
        self.put(path, &val.to_le_bytes());
    }

    pub(super) fn flag(&mut self, path: &[u64], b: bool) {
        self.put(path, &[u8::from(b)]);
    }

    pub(super) fn byte_enum(&mut self, path: &[u64], disc: u64) {
        self.word(&path_at(path, 0), disc);
    }

    pub(super) fn clock(&mut self, path: &[u64], t: DateTime) {
        self.streams
            .entry(path.to_vec())
            .or_insert_with(Stream::new)
            .time(t);
    }

    pub(super) fn packed_date(&mut self, path: &[u64], packed: i32) {
        self.put(path, &days_from_ce(packed as u32).to_le_bytes());
    }

    fn date(&mut self, path: &[u64], d: FeeDate) {
        self.packed_date(path, d.0.packed);
    }

    pub(super) fn unit(&mut self, path: &[u64], val: u64) {
        self.word(&path_at(path, 0), val);
        self.put(&path_at(path, 1), &[]);
    }

    fn quad(&mut self, path: &[u64], rates: FeeRates) {
        for (i, r) in rates.0.into_iter().enumerate() {
            self.word(&path_at(path, i as u64), r.0);
        }
    }

    pub(super) fn string(&mut self, path: &[u64], text: &str) {
        self.word(path, text.len() as u64);
        self.put(path, text.as_bytes());
    }

    pub(super) fn u64_set(&mut self, path: &[u64], set: &BTreeSet<u64>) {
        let ep = path_at(path, 0);
        for &val in set {
            self.word(&ep, val);
        }
        self.word(&path_at(path, 1), set.len() as u64);
    }

    pub(super) fn addr_set(&mut self, path: &[u64], set: &BTreeSet<User>) {
        let ep = path_at(path, 0);
        for user in set {
            self.put(&ep, &user.0);
        }
        self.word(&path_at(path, 1), set.len() as u64);
    }

    pub(super) fn tagged(
        &mut self,
        path: &[u64],
        some: bool,
        payload: impl FnOnce(&mut Self, &[u64]),
    ) {
        if some {
            payload(self, &path_at(path, 0));
        }
        self.word(&path_at(path, 1), u64::from(some));
    }

    fn nonzero_unit(&mut self, path: &[u64], val: Option<u64>) {
        self.tagged(path, val.is_some(), |s, q| s.unit(q, val.unwrap()));
    }

    pub(super) fn finish(self) -> Node {
        let mut nodes: BTreeMap<Vec<u64>, Node> = self
            .streams
            .into_iter()
            .filter_map(|(path, stream)| Some((path, stream.finish()?)))
            .collect();
        for path in self.empty_branches {
            nodes.entry(path).or_insert_with(|| Node::Nested(Vec::new()));
        }
        let leaves: Vec<_> = nodes.into_iter().collect();
        Node::Nested(sink_branch(&leaves, 0))
    }
}

fn sink_branch(leaves: &[(Vec<u64>, Node)], depth: usize) -> Vec<ReductionRow> {
    let mut rows = Vec::new();
    let mut start = 0;
    while start < leaves.len() {
        let index = leaves[start].0[depth];
        let end = start + leaves[start..].partition_point(|(p, _)| p[depth] == index);
        let group = &leaves[start..end];
        let value = if group.len() == 1 && group[0].0.len() == depth + 1 {
            group[0].1.clone()
        } else {
            Node::Nested(sink_branch(group, depth + 1))
        };
        rows.push(ReductionRow { index, value });
        start = end;
    }
    rows
}

// Locus child 3 `ftr`: #115 0x3d24e80 (`locus_ftr.rs`).
fn project_locus_ftr(f: &FeeTracker) -> Node {
    let mut sink = Sink::default();
    let s = &f.fee_schedule;
    sink.quad(&[0, 0], s.rates);
    for vip in &s.tiers.vip {
        sink.unit(&[0, 1, 0, 0, 0], vip.ntl_cutoff);
        sink.quad(&[0, 1, 0, 0, 1], vip.rates);
        sink.word(&[0, 1, 0, 0, 2], vip.staking_keep_frac_for_referrer.0);
    }
    sink.word(&[0, 1, 0, 1], s.tiers.vip.len() as u64);
    for mm in &s.tiers.mm {
        sink.word(&[0, 1, 1, 0, 0], mm.maker_fraction_cutoff.0);
        sink.word(&[0, 1, 1, 0, 1], mm.add.0);
    }
    sink.word(&[0, 1, 1, 1], s.tiers.mm.len() as u64);
    sink.word(&[0, 2], s.referral_discount.0);
    sink.word(&[0, 3], s.referrer_keep.0);
    sink.put(&[0, 4], &s.destination.0);
    for (u, frac) in &s.extra_destination_fractions {
        sink.put(&[0, 5, 0], &u.0);
        sink.word(&[0, 5, 1], frac.0);
    }
    sink.word(&[0, 5, 2], s.extra_destination_fractions.len() as u64);
    for tier in &s.stake_discount_tiers.tiers {
        sink.word(&[0, 6, 0, 0, 0], tier.boms.0);
        sink.word(&[0, 6, 0, 0, 1], tier.discount.0);
    }
    sink.word(&[0, 6, 0, 1], s.stake_discount_tiers.tiers.len() as u64);
    sink.put(&[0, 7], &[u8::from(s.weigh_spot_volume_double)]);

    for u in &f.unrewarded_users {
        sink.put(&[1, 0], &u.0);
    }
    sink.word(&[1, 1], f.unrewarded_users.len() as u64);

    for (u, fu) in &f.user_states.0 {
        sink.put(&[2, 0], &u.0);
        sink.tagged(&[2, 1, 0], fu.r.is_some(), |sk, q| {
            sk.put(q, &fu.r.unwrap().0);
        });
        sink.tagged(&[2, 1, 1], fu.fee.is_some(), |sk, q| {
            let fee = fu.fee.as_ref().unwrap();
            sk.quad(&path_at(q, 0), fee.r);
            sk.word(&path_at(q, 1), fee.b.0);
            sk.tagged(&path_at(q, 2), fee.t.is_some(), |sk, tq| {
                let tr = fee.t.as_ref().unwrap();
                sk.quad(&path_at(tq, 0), tr.b);
                sk.quad(&path_at(tq, 1), tr.n);
                sk.date(&path_at(tq, 2), tr.e);
            });
            sk.word(&path_at(q, 3), fee.s.0);
        });
        for (k, &v) in &fu.m {
            sink.put(&[2, 1, 2, 0], &k.0);
            sink.word(&[2, 1, 2, 1], v);
        }
        sink.word(&[2, 1, 2, 2], fu.m.len() as u64);
        sink.tagged(&[2, 1, 3], fu.l.is_some(), |sk, q| {
            sk.date(q, fu.l.unwrap());
        });
        for (&k, ft) in &fu.tokens {
            sink.word(&[2, 1, 4, 0], k);
            sink.word(&[2, 1, 4, 1, 0], ft.v);
            for (i, val) in [ft.u, ft.c, ft.r, ft.f, ft.t].into_iter().enumerate() {
                sink.unit(&[2, 1, 4, 1, (i + 1) as u64], val);
            }
        }
        sink.word(&[2, 1, 4, 2], fu.tokens.len() as u64);
    }
    sink.word(&[2, 2], f.user_states.0.len() as u64);

    for (u, rf) in &f.referrer_states {
        sink.put(&[3, 0], &u.0);
        sink.string(&[3, 1, 0], &rf.code);
        sink.word(&[3, 1, 1], rf.n);
        for (ru, r) in &rf.referrals {
            sink.put(&[3, 1, 2, 0], &ru.0);
            sink.clock(&[3, 1, 2, 1, 0], r.t);
        }
        sink.word(&[3, 1, 2, 2], rf.referrals.len() as u64);
        sink.word(&[3, 1, 3], rf.b);
        sink.word(&[3, 1, 4], rf.n_per_bucket);
    }
    sink.word(&[3, 2], f.referrer_states.len() as u64);

    for (code, u) in &f.code_to_referrer {
        sink.string(&[4, 0], code);
        sink.put(&[4, 1], &u.0);
    }
    sink.word(&[4, 2], f.code_to_referrer.len() as u64);

    sink.word(&[5], f.referral_bucket_millis);
    sink.unit(&[6], f.total_fees_collected.0 as u64);
    sink.unit(&[7], f.total_spot_fees_collected);

    for (u, inner) in &f.collected_builder_fees {
        sink.put(&[8, 0], &u.0);
        for (&k, &v) in inner {
            sink.word(&[8, 1, 0], k);
            sink.unit(&[8, 1, 1], v);
        }
        sink.word(&[8, 1, 2], inner.len() as u64);
    }
    sink.word(&[8, 2], f.collected_builder_fees.len() as u64);
    sink.put(&[9], &[u8::from(f.trials_disabled)]);

    sink.finish()
}

// Locus child 8 `blp`: #115 0x37146b0 (`locus_blp.rs`).
fn project_locus_blp(p: &BolePool) -> Node {
    let mut sink = Sink::default();
    let put_limits = |sk: &mut Sink, idx: u64, lim: &BucketLimits| {
        sk.word(&[idx, 0], lim.n);
        sk.word(&[idx, 1], lim.m.0.get());
    };
    for (idx, flag) in [
        (0, p.dp),
        (1, p.du),
        (2, p.o),
        (3, p.os),
        (6, p.e),
        (19, p.bwo),
    ] {
        sink.put(&[idx], &[u8::from(flag)]);
    }
    sink.word(&[4], p.pmmt);
    sink.word(&[5], p.pmmu);
    sink.word(&[7], p.pmv);
    sink.unit(&[8], p.pma.0 as u64);

    sink.put(&[9, 0], &[u8::from(p.r.u)]);
    sink.word(&[9, 1], p.r.p);
    for (&k, res) in &p.r.t {
        sink.word(&[9, 2, 0], k);
        sink.clock(&[9, 2, 1, 0], res.time);
        sink.unit(&[9, 2, 1, 1], res.t);
        sink.unit(&[9, 2, 1, 2], res.p);
        sink.unit(&[9, 2, 1, 3], res.pc);
        sink.nonzero_unit(&[9, 2, 1, 4], res.upper_m.map(|x| x.0.get()));
        sink.nonzero_unit(&[9, 2, 1, 5], res.m.map(|x| x.0.get()));
        for leg in [&res.legs.0, &res.legs.1] {
            sink.unit(&[9, 2, 1, 6, 0, 0], leg.t);
            sink.unit(&[9, 2, 1, 6, 0, 1], leg.m);
            sink.unit(&[9, 2, 1, 6, 0, 2], leg.u);
            sink.word(&[9, 2, 1, 6, 0, 3], leg.i);
        }
        sink.word(&[9, 2, 1, 6, 1], 2);
        for (ci, val) in [res.curve.i, res.curve.a, res.curve.k, res.curve.u]
            .into_iter()
            .enumerate()
        {
            sink.word(&[9, 2, 1, 7, ci as u64], val);
        }
        sink.unit(&[9, 2, 1, 8], res.o.0.get());
        sink.tagged(&[9, 2, 1, 9], res.v.is_some(), |sk, q| {
            sk.word(q, res.v.unwrap());
        });
    }
    sink.word(&[9, 2, 2], p.r.t.len() as u64);

    sink.word(&[10], p.p.0);
    sink.word(&[11], p.n.0);

    sink.tagged(&[12, 0], p.b.e.is_some(), |sk, q| {
        sk.word(q, p.b.e.unwrap().0);
    });
    for (k, bt) in &p.b.er.0 {
        sink.word(&[12, 1, 0], *k);
        sink.nonzero_unit(&[12, 1, 1, 0], bt.p.map(|x| x.0.get()));
        sink.nonzero_unit(&[12, 1, 1, 1], bt.upper_p.map(|x| x.0.get()));
        sink.tagged(&[12, 1, 1, 2], bt.c.is_some(), |sk, q| {
            sk.unit(q, bt.c.unwrap());
        });
    }
    sink.word(&[12, 1, 2], p.b.er.0.len() as u64);

    sink.word(&[13, 0], p.bog.last_bucket);
    sink.word(&[13, 1], p.bog.bucket_millis.get());
    put_limits(&mut sink, 14, &p.pmdl);
    put_limits(&mut sink, 15, &p.pml);
    sink.word(&[16, 0], p.uobc.n);
    sink.clock(&[16, 1], p.uobc.t);
    put_limits(&mut sink, 17, &p.ubgl);
    put_limits(&mut sink, 18, &p.ubul);
    sink.unit(&[20], p.mbs);

    for (u, bu) in &p.u {
        sink.put(&[21, 0], &u.0);
        sink.word(&[21, 1, 0, 0], bu.o.n);
        sink.clock(&[21, 1, 0, 1], bu.o.t);
        for (&tk, (l0, l1)) in &bu.t {
            sink.word(&[21, 1, 1, 0], tk);
            for leg in [l0, l1] {
                sink.unit(&[21, 1, 1, 1, 0, 0], leg.b);
                sink.unit(&[21, 1, 1, 1, 0, 1], leg.s);
            }
            sink.word(&[21, 1, 1, 1, 1], 2);
        }
        sink.word(&[21, 1, 1, 2], bu.t.len() as u64);
    }
    sink.word(&[21, 2], p.u.len() as u64);

    sink.finish()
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

    /// Extended projection covering the 32 base Exchange slots + 26 additional
    /// recovered Exchange slots (0 `locus` when all 16 Locus children are present,
    /// 1 `perp_dexs`, 2 `spot_books`, 3, 6, 8, 9, 10, 18, 19, 21, 22, 32 `vtg`,
    /// 34, 35, 36, 39 `validator_l1_vote_tracker`, 40, 41 `action_delayer`, 48,
    /// 49, 52, 53, 56, 57, 58 => 58/59) and all 16/16 Locus children (6 base +
    /// 10 extended: 1 `cls`, 2 `scl`, 3 `ftr`, 4 `ust`, 7 `uaR`, 8 `blp`,
    /// 10 `ctr`, 11 `uac`, 12 `vlt`, 15 `msc`).
    ///
    /// Slot 31 (`hyper_evm`) requires paired RocksDB `evm_db` [`LtHashes`] because
    /// the named MessagePack wire carries `NoEvmDb`; use
    /// [`Self::root_inputs_extended_with_evm_lt_hashes`] to project slot 31
    /// (completing all 59/59 Exchange slots & 16/16 Locus children).
    ///
    /// Absent fields remain `None` (never synthesized as empty). Any present
    /// field with an invalid encoding or trailing bytes fails closed with
    /// [`InputError::UnsupportedField`].
    pub fn root_inputs_extended(&self) -> Result<StateFileInputs, InputError> {
        self.root_inputs_extended_with_evm_lt_hashes(None)
    }

    /// Extended projection that also projects Exchange slot 31 (`hyper_evm`,
    /// completing all 59/59 Exchange slots & 16/16 Locus children) when both
    /// `self.exchange.fields[31]` and the paired RocksDB `evm_db` [`LtHashes`]
    /// are supplied. When `evm_lt_hashes` is `None`, slot 31 stays `None`
    /// (never fabricating zero `LtHash` accumulators).
    pub fn root_inputs_extended_with_evm_lt_hashes(
        &self,
        evm_lt_hashes: Option<&LtHashes>,
    ) -> Result<StateFileInputs, InputError> {
        use InputError::UnsupportedField as unsupported;
        let mut out = self.root_inputs()?;

        if let Some(bytes) = self.exchange.fields[1] {
            let dexes: PerpDexs = decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[1]))?;
            out.slots[1] = Some(CaptureSlot::Value(project_perp_dexs(&dexes)));
        }
        if let Some(bytes) = self.exchange.fields[2] {
            let books: Books = decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[2]))?;
            out.slots[2] = Some(CaptureSlot::Value(project_spot_books(&books)));
        }
        if let Some(bytes) = self.exchange.fields[3] {
            let tracker: AgentTracker =
                decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[3]))?;
            out.slots[3] = Some(CaptureSlot::Value(project_agent_tracker(&tracker)));
        }
        if let Some(bytes) = self.exchange.fields[6] {
            let tracker: SubAccountTracker =
                decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[6]))?;
            out.slots[6] = Some(CaptureSlot::Value(project_sub_account_tracker(&tracker)));
        }
        if let Some(bytes) = self.exchange.fields[8] {
            let bridge: Bridge2 = decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[8]))?;
            out.slots[8] = Some(CaptureSlot::Value(project_bridge2(&bridge)));
        }
        if let Some(bytes) = self.exchange.fields[9] {
            let staking: Staking = decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[9]))?;
            out.slots[9] = Some(CaptureSlot::Value(project_staking(&staking)));
        }
        if let Some(bytes) = self.exchange.fields[10] {
            let c_staking: CStaking =
                decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[10]))?;
            out.slots[10] = Some(CaptureSlot::Value(project_c_staking(&c_staking)));
        }
        if let Some(bytes) = self.exchange.fields[18] {
            let tracker: SpotTwapTracker =
                decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[18]))?;
            out.slots[18] = Some(CaptureSlot::Value(project_spot_twap_tracker(&tracker)));
        }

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
        if let (Some(bytes), Some(lt_hashes)) = (self.exchange.fields[31], evm_lt_hashes) {
            let evm: HyperEvm = decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[31]))?;
            out.slots[31] = Some(CaptureSlot::Value(project_hyper_evm(&evm, lt_hashes)));
        }
        if let Some(bytes) = self.exchange.fields[32] {
            let vtg: Vtg = decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[32]))?;
            let node = project_vtg(&vtg).ok_or(unsupported(EXCHANGE_FIELDS[32]))?;
            out.slots[32] = Some(CaptureSlot::Value(node));
        }
        if let Some(bytes) = self.exchange.fields[39] {
            let tracker: ValidatorL1VoteTracker =
                decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[39]))?;
            let node = project_validator_l1_vote_tracker(&tracker)
                .ok_or(unsupported(EXCHANGE_FIELDS[39]))?;
            out.slots[39] = Some(CaptureSlot::Value(node));
        }
        if let Some(bytes) = self.exchange.fields[41] {
            let delayer: ActionDelayer =
                decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[41]))?;
            let node = project_action_delayer(&delayer).ok_or(unsupported(EXCHANGE_FIELDS[41]))?;
            out.slots[41] = Some(CaptureSlot::Value(node));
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
        if let Some(bytes) = self.exchange.fields[53] {
            let pt: PriorityTracker =
                decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[53]))?;
            out.slots[53] = Some(CaptureSlot::Value(project_priority_tracker(&pt)));
        }
        for slot in [56, 57] {
            if let Some(bytes) = self.exchange.fields[slot] {
                let tracker: HashSignatureTracker =
                    decode_exact(bytes).ok_or(unsupported(EXCHANGE_FIELDS[slot]))?;
                out.slots[slot] =
                    Some(CaptureSlot::Value(project_hash_signature_tracker(&tracker)));
            }
        }
        if let Some(bytes) = self.exchange.fields[58] {
            let (msc, left) = exchange_misc::decode_exchange_misc_with_depth(bytes, 32)
                .map_err(|_| unsupported(EXCHANGE_FIELDS[58]))?;
            if left != 0 {
                return Err(unsupported(EXCHANGE_FIELDS[58]));
            }
            out.slots[58] = Some(CaptureSlot::Value(project_exchange_misc(&msc)));
        }

        if let Some(bytes) = self.locus.fields[1] {
            let cls: Clearinghouses = decode_exact(bytes).ok_or(unsupported(LOCUS_FIELDS[1]))?;
            out.locus[1] = Some(project_locus_cls(&cls));
        }
        if let Some(bytes) = self.locus.fields[2] {
            let scl: SpotClearinghouse =
                decode_exact(bytes).ok_or(unsupported(LOCUS_FIELDS[2]))?;
            out.locus[2] = Some(project_locus_scl(&scl));
        }
        if let Some(bytes) = self.locus.fields[3] {
            let ftr: FeeTracker = decode_exact(bytes).ok_or(unsupported(LOCUS_FIELDS[3]))?;
            out.locus[3] = Some(project_locus_ftr(&ftr));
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
        if let Some(bytes) = self.locus.fields[8] {
            let blp: BolePool = decode_exact(bytes).ok_or(unsupported(LOCUS_FIELDS[8]))?;
            out.locus[8] = Some(project_locus_blp(&blp));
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

        if out.locus.iter().all(Option::is_some) {
            let children = out.locus.each_ref().map(|child| child.clone().unwrap());
            out.slots[0] = Some(CaptureSlot::Value(group(children)));
        }

        Ok(out)
    }
}
