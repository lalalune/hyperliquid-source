//! Pure-Rust cross-check of every `#115`-emulated spot fee breakdown vector
//! (`0x3c16680`, `0x3c11de0`, `0x3c00900`) from
//! `research/work-items/RE-004-i3913-spot-fee-breakdown-emulation-115/vectors.jsonl`
//! against `node115_fees::spot_fee_breakdown`, plus integration with `spot_fill::settle_spot_fill`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;

use node115_assets::qtys::OverflowKind;
use node115_fees::credit::SecondarySplitRow;
use node115_fees::daily_lanes::DailyVolumes;
use node115_fees::fill_settlement::FeeUsers;
use node115_fees::selection::StakeRow;
use node115_fees::spot_fee_breakdown::{
    IgnoreSpotFeeOverflows, RecordingSpotFeeOverflows, SpotBuilderCredit, SpotBuilderOrder,
    SpotFeeBreakdown, SpotFeeError, SpotFeeGroupRow, SpotFeeGroupTarget, SpotFeeMarketConfig,
    SpotFeeOverflowSite, SpotFeeRequest, SpotFeeTracker, SpotFillFeeError, SpotGroupFeeError,
    SpotGroupFeePreview, SpotPricingMode, SpotReferralCredit, SpotUserFeeState, SpotUserRecord,
};
use node115_fees::spot_fill::{Site, SiteSink, SpotFill, SpotVolumes, settle_spot_fill};

// ---------------------------------------------------------------- minimal zero-dep JSON parser

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, ch: u8) {
        self.skip_ws();
        assert_eq!(self.bytes[self.pos], ch);
        self.pos += 1;
    }

    fn parse_str(&mut self) -> String {
        self.expect(b'"');
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return out;
            }
            if b == b'\\' {
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => panic!("unsupported escape: {}", other as char),
                }
            } else {
                out.push(b as char);
            }
        }
        panic!("unterminated string");
    }

    fn parse_value(&mut self) -> Json {
        match self.peek().expect("unexpected EOF") {
            b'{' => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Json::Obj(map);
                }
                loop {
                    let k = self.parse_str();
                    self.expect(b':');
                    let v = self.parse_value();
                    map.insert(k, v);
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            break;
                        }
                        other => panic!("unexpected in object: {other:?}"),
                    }
                }
                Json::Obj(map)
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Json::Arr(items);
                }
                loop {
                    items.push(self.parse_value());
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        other => panic!("unexpected in array: {other:?}"),
                    }
                }
                Json::Arr(items)
            }
            b'"' => Json::Str(self.parse_str()),
            b't' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"true");
                self.pos += 4;
                Json::Bool(true)
            }
            b'f' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 5], b"false");
                self.pos += 5;
                Json::Bool(false)
            }
            b'n' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                Json::Null
            }
            b'-' | b'0'..=b'9' => {
                let start = self.pos;
                if self.bytes[self.pos] == b'-' {
                    self.pos += 1;
                }
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let text = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
                if text.starts_with('-') {
                    Json::Int(text.parse::<i64>().unwrap())
                } else {
                    Json::Uint(text.parse::<u64>().unwrap())
                }
            }
            other => panic!("unexpected JSON byte: {}", other as char),
        }
    }
}

impl Json {
    fn obj(&self) -> &BTreeMap<String, Json> {
        match self {
            Json::Obj(m) => m,
            other => panic!("expected obj, got {other:?}"),
        }
    }
    fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("expected arr, got {other:?}"),
        }
    }
    fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected str, got {other:?}"),
        }
    }
    fn bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            other => panic!("expected bool, got {other:?}"),
        }
    }
    fn as_u64(&self) -> u64 {
        match self {
            Json::Uint(u) => *u,
            Json::Int(i) => u64::try_from(*i).unwrap(),
            other => panic!("expected u64, got {other:?}"),
        }
    }
    fn as_i64(&self) -> i64 {
        match self {
            Json::Int(i) => *i,
            Json::Uint(u) => i64::try_from(*u).unwrap(),
            other => panic!("expected i64, got {other:?}"),
        }
    }
    fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }
    fn field(&self, k: &str) -> &Json {
        self.obj()
            .get(k)
            .unwrap_or_else(|| panic!("missing key {k}"))
    }
}

fn parse_f64_hex(s: &str) -> f64 {
    let hex = s.strip_prefix("0x").expect("hex prefix");
    f64::from_bits(u64::from_str_radix(hex, 16).unwrap())
}

fn parse_addr(s: &str) -> [u8; 20] {
    assert_eq!(s.len(), 40);
    let mut out = [0u8; 20];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn parse_rates(j: &Json) -> [f64; 4] {
    let a = j.arr();
    assert_eq!(a.len(), 4);
    [
        parse_f64_hex(a[0].str()),
        parse_f64_hex(a[1].str()),
        parse_f64_hex(a[2].str()),
        parse_f64_hex(a[3].str()),
    ]
}

fn parse_tracker(j: &Json) -> SpotFeeTracker {
    let stake_tiers = j
        .field("stake_tiers")
        .arr()
        .iter()
        .map(|row| {
            let r = row.arr();
            StakeRow {
                bps_of_max_supply_staked: parse_f64_hex(r[0].str()),
                discount: parse_f64_hex(r[1].str()),
            }
        })
        .collect();
    let mut users = BTreeMap::new();
    for u in j.field("users").arr() {
        let addr = parse_addr(u.field("address").str());
        let state = if u.field("state").is_null() {
            None
        } else {
            let st = u.field("state");
            Some(SpotUserFeeState {
                rates: parse_rates(st.field("rates")),
                staked_bps: parse_f64_hex(st.field("staked_bps").str()),
                previous_rates: parse_rates(st.field("previous_rates")),
                trial_active: st.field("trial_active").bool(),
                referrer_scale: parse_f64_hex(st.field("referrer_scale").str()),
            })
        };
        let token_volumes = u
            .field("token_volumes")
            .arr()
            .iter()
            .map(Json::as_u64)
            .collect();
        let referrer = if u.field("referrer").is_null() {
            None
        } else {
            Some(parse_addr(u.field("referrer").str()))
        };
        users.insert(
            addr,
            SpotUserRecord {
                state,
                token_volumes,
                referrer,
            },
        );
    }
    SpotFeeTracker {
        stake_tiers,
        base_rates: parse_rates(j.field("base_rates")),
        referral_discount_rate: parse_f64_hex(j.field("referral_discount_rate").str()),
        spot_referrer_fraction: parse_f64_hex(j.field("spot_referrer_fraction").str()),
        users,
    }
}

fn parse_builder_order(j: &Json) -> Option<SpotBuilderOrder> {
    if j.is_null() {
        return None;
    }
    let shares = j
        .field("shares")
        .arr()
        .iter()
        .map(|row| SecondarySplitRow {
            numerator: row.field("numerator").as_u64(),
            recipient: parse_addr(row.field("recipient").str()),
        })
        .collect();
    Some(SpotBuilderOrder {
        shares,
        fee_rate: j.field("fee_rate").as_u64(),
        address: parse_addr(j.field("address").str()),
    })
}

fn parse_expected_breakdown(j: &Json) -> SpotFeeBreakdown {
    let referral = if j.field("referral").is_null() {
        None
    } else {
        let r = j.field("referral");
        Some(SpotReferralCredit {
            amount: r.field("amount").as_u64(),
            recipient: parse_addr(r.field("recipient").str()),
        })
    };
    let builder = if j.field("builder").is_null() {
        None
    } else {
        let b = j.field("builder");
        let shares = b
            .field("shares")
            .arr()
            .iter()
            .map(|row| SecondarySplitRow {
                numerator: row.field("numerator").as_u64(),
                recipient: parse_addr(row.field("recipient").str()),
            })
            .collect();
        Some(SpotBuilderCredit {
            shares,
            amount: b.field("amount").as_u64(),
            address: parse_addr(b.field("address").str()),
        })
    };
    let sp = j.field("split").arr();
    SpotFeeBreakdown {
        referral,
        builder,
        debit: j.field("debit").as_u64(),
        rebate: j.field("rebate").as_u64(),
        trial: j.field("trial").as_u64(),
        split: [sp[0].as_i64(), sp[1].as_i64()],
    }
}

fn parse_expected_reports(j: &Json) -> Vec<(SpotFeeOverflowSite, OverflowKind)> {
    j.arr()
        .iter()
        .map(|s| match s.str() {
            "VolumeSum" => (SpotFeeOverflowSite::VolumeSum, OverflowKind::UnsignedAdd),
            "DebitBuilderAdd" => (
                SpotFeeOverflowSite::DebitBuilderAdd,
                OverflowKind::UnsignedAdd,
            ),
            "SplitResidualSub" => (
                SpotFeeOverflowSite::SplitResidualSub,
                OverflowKind::SignedSub,
            ),
            other => panic!("unknown report site {other}"),
        })
        .collect()
}

fn parse_market(j: &Json) -> SpotFeeMarketConfig {
    let pairs = j
        .field("pairs")
        .arr()
        .iter()
        .map(|p| {
            let a = p.arr();
            (a[0].as_u64(), a[1].as_u64())
        })
        .collect();
    let fifth_tokens: BTreeSet<u64> = j
        .field("fifth_tokens")
        .arr()
        .iter()
        .map(Json::as_u64)
        .collect();
    let classified_tokens: BTreeSet<u64> = j
        .field("classified_tokens")
        .arr()
        .iter()
        .map(Json::as_u64)
        .collect();
    let token_to_group = j
        .field("token_to_group")
        .obj()
        .iter()
        .map(|(k, v)| (k.parse::<u64>().unwrap(), v.as_u64()))
        .collect();
    let groups = j
        .field("groups")
        .obj()
        .iter()
        .map(|(k, v)| {
            let gid = k.parse::<u64>().unwrap();
            let status = u8::try_from(v.field("status").as_u64()).unwrap();
            let target = if status == 2 {
                SpotFeeGroupTarget::Rejected(u8::try_from(v.field("aux_code").as_u64()).unwrap())
            } else {
                SpotFeeGroupTarget::Active {
                    tag: status,
                    destination: parse_addr(v.field("destination").str()),
                }
            };
            let row = SpotFeeGroupRow {
                multiplier: parse_f64_hex(v.field("multiplier").str()),
                target,
            };
            (gid, row)
        })
        .collect();
    SpotFeeMarketConfig {
        pairs,
        fifth_tokens,
        classified_tokens,
        token_to_group,
        groups,
        scale: parse_f64_hex(j.field("scale").str()),
    }
}

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../research/work-items/RE-004-i3913-spot-fee-breakdown-emulation-115/vectors.jsonl")
}

#[test]
fn emulated_115_spot_fee_breakdown_vectors_match_rust() {
    let raw = std::fs::read_to_string(vectors_path()).expect("read vectors.jsonl");
    let mut direct_count = 0usize;
    let mut caller_fill_count = 0usize;
    let mut caller_group_count = 0usize;

    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let row = Parser::new(line).parse_value();
        let case = row.field("case");
        let expected = row.field("expected");
        let id = case.field("id").str();
        let kind = case.field("kind").str();
        let tracker = parse_tracker(case.field("tracker"));
        let expected_reports = parse_expected_reports(expected.field("reports"));
        let status = expected.field("status").str();
        let mut sink = RecordingSpotFeeOverflows::default();

        match kind {
            "direct" => {
                direct_count += 1;
                let req_j = case.field("request");
                let builder = parse_builder_order(req_j.field("builder"));
                let multiplier = if req_j.field("multiplier").is_null() {
                    None
                } else {
                    Some(parse_f64_hex(req_j.field("multiplier").str()))
                };
                let req = SpotFeeRequest {
                    multiplier,
                    scale: parse_f64_hex(req_j.field("scale").str()),
                    settle: req_j.field("settle").bool(),
                    pricing: SpotPricingMode::try_from(
                        u8::try_from(req_j.field("pricing").as_u64()).unwrap(),
                    )
                    .unwrap(),
                    notional: req_j.field("notional").as_u64(),
                    builder: builder.as_ref(),
                    user: parse_addr(req_j.field("user").str()),
                    cross: req_j.field("cross").bool(),
                    mode: u8::try_from(req_j.field("mode").as_u64()).unwrap(),
                };
                if status == "diverge" {
                    let dkind = expected.field("diverge_kind").str();
                    if dkind == "unwrap_failed" {
                        let res = tracker.spot_fee_breakdown(&req, &mut sink);
                        assert_eq!(res, Err(SpotFeeError::NegativeNotional), "case {id}");
                        assert_eq!(sink.0, expected_reports, "reports mismatch on {id}");
                    } else {
                        // Allocator capacity overflow / OOM controls are native host-allocator paths.
                        assert_eq!(dkind, "alloc_error", "unexpected diverge {dkind} on {id}");
                    }
                } else {
                    assert_eq!(status, "ok", "case {id}");
                    let got = tracker
                        .spot_fee_breakdown(&req, &mut sink)
                        .unwrap_or_else(|e| panic!("unexpected error on {id}: {e:?}"));
                    let want = parse_expected_breakdown(expected.field("breakdown"));
                    assert_eq!(got, want, "breakdown mismatch on {id}");
                    assert_eq!(sink.0, expected_reports, "reports mismatch on {id}");
                }
            }
            "caller_fill" => {
                caller_fill_count += 1;
                let market = parse_market(case.field("market"));
                let call = case.field("call");
                let builder = parse_builder_order(call.field("builder"));
                let res = market.quote_spot_fill_fee(
                    &tracker,
                    usize::try_from(call.field("spot_index").as_u64()).unwrap(),
                    call.field("notional").as_u64(),
                    parse_addr(call.field("user").str()),
                    call.field("cross").bool(),
                    u8::try_from(call.field("mode").as_u64()).unwrap(),
                    call.field("settle").bool(),
                    builder.as_ref(),
                    &mut sink,
                );
                if status == "diverge" {
                    assert_eq!(expected.field("diverge_kind").str(), "bounds_check");
                    assert_eq!(res, Err(SpotFillFeeError::SpotIndexOutOfBounds), "case {id}");
                    assert_eq!(sink.0, expected_reports, "reports mismatch on {id}");
                } else {
                    assert_eq!(status, "ok", "case {id}");
                    let got = res.unwrap_or_else(|e| panic!("unexpected error on {id}: {e:?}"));
                    let want = parse_expected_breakdown(expected.field("breakdown"));
                    assert_eq!(got, want, "caller_fill mismatch on {id}");
                    assert_eq!(sink.0, expected_reports, "reports mismatch on {id}");
                }
            }
            "caller_group" => {
                caller_group_count += 1;
                let market = parse_market(case.field("market"));
                let call = case.field("call");
                let res = market.quote_spot_group_preview(
                    &tracker,
                    call.field("group_id").as_u64(),
                    call.field("extra_word").as_u64(),
                    call.field("notional").as_u64(),
                    parse_addr(call.field("user").str()),
                    u8::try_from(call.field("mode").as_u64()).unwrap(),
                    &mut sink,
                );
                if status == "rejected" {
                    let code = u8::try_from(expected.field("code").as_u64()).unwrap();
                    assert_eq!(res, Err(SpotGroupFeeError::Rejected(code)), "case {id}");
                    assert_eq!(sink.0, expected_reports, "reports mismatch on {id}");
                } else {
                    assert_eq!(status, "ok", "case {id}");
                    let got = res.unwrap_or_else(|e| panic!("unexpected error on {id}: {e:?}"));
                    let want = SpotGroupFeePreview {
                        breakdown: parse_expected_breakdown(expected.field("breakdown")),
                        extra_word: expected.field("extra_word").as_u64(),
                        target_tag: u8::try_from(expected.field("group_status").as_u64()).unwrap(),
                        destination: parse_addr(expected.field("destination").str()),
                    };
                    assert_eq!(got, want, "caller_group mismatch on {id}");
                    assert_eq!(sink.0, expected_reports, "reports mismatch on {id}");
                }
            }
            other => panic!("unknown case kind {other}"),
        }
    }

    assert!(direct_count >= 40, "expected >= 40 direct vectors, got {direct_count}");
    assert!(caller_fill_count >= 7, "expected >= 7 caller_fill vectors, got {caller_fill_count}");
    assert!(caller_group_count >= 4, "expected >= 4 caller_group vectors, got {caller_group_count}");
}

struct IgnoreSiteSink;
impl SiteSink for IgnoreSiteSink {
    fn report(&mut self, _site: Site, _kind: OverflowKind) {}
}

#[test]
fn breakdown_bridges_cleanly_into_spot_fill_settlement() {
    let alice = [0x11; 20];
    let bob = [0x22; 20];
    let referrer = [0x33; 20];
    let builder = [0x44; 20];
    let share_recip = [0x55; 20];

    let mut tracker = SpotFeeTracker {
        stake_tiers: vec![StakeRow {
            bps_of_max_supply_staked: 100.0,
            discount: 0.10,
        }],
        base_rates: [0.0, 0.0, 0.001, 0.0005],
        referral_discount_rate: 0.04,
        spot_referrer_fraction: 0.10,
        users: BTreeMap::new(),
    };
    tracker.users.insert(
        alice,
        SpotUserRecord {
            state: Some(SpotUserFeeState {
                rates: [0.0, 0.0, 0.001, 0.0005],
                staked_bps: 0.0,
                previous_rates: [0.0, 0.0, 0.0015, 0.0005],
                trial_active: true,
                referrer_scale: 1.0,
            }),
            token_volumes: vec![1_000],
            referrer: Some(referrer),
        },
    );
    let order = SpotBuilderOrder {
        shares: vec![SecondarySplitRow {
            numerator: 25_000,
            recipient: share_recip,
        }],
        fee_rate: 50,
        address: builder,
    };
    let req = SpotFeeRequest {
        multiplier: None,
        scale: 1.0,
        settle: true,
        pricing: SpotPricingMode::Standard,
        notional: 10_000_000,
        builder: Some(&order),
        user: alice,
        cross: true,
        mode: 1,
    };
    let breakdown = tracker
        .spot_fee_breakdown(&req, &mut IgnoreSpotFeeOverflows)
        .unwrap();
    let quote_rec = breakdown.to_fill_quote_record();
    assert_eq!(quote_rec.debit, breakdown.debit);
    assert_eq!(quote_rec.trial, breakdown.trial);
    assert_eq!(quote_rec.referral_amount, breakdown.referral.unwrap().amount);

    let mut fees = FeeUsers::default();
    let mut volumes = SpotVolumes {
        users: BTreeMap::new(),
        exchange: DailyVolumes::Ring(VecDeque::new()),
    };
    let fill = SpotFill {
        side: 0,
        users: [alice, bob],
        marker: 0,
        date: 20261220,
        token: 0,
        classified: false,
        raw: 10_000_000,
        scaled: 10_000_000,
        quote: &quote_rec,
    };
    settle_spot_fill(&mut fees, &mut volumes, &fill, &mut IgnoreSiteSink);
    let alice_cell = *fees.cell(alice, 0);
    assert_eq!(alice_cell.t, breakdown.trial);
    assert_eq!(alice_cell.r, breakdown.referral.unwrap().amount);
    assert_eq!(fees.cell(referrer, 0).u, breakdown.referral.unwrap().amount);
    assert!(fees.cell(share_recip, 0).u > 0);
    assert!(fees.cell(builder, 0).u > 0);
}

#[test]
fn caller_group_rejects_malformed_active_tag_2() {
    let tracker = SpotFeeTracker {
        base_rates: [0.0, 0.0, 0.001, 0.0005],
        ..Default::default()
    };
    let mut dest = [0x99; 20];
    dest[0] = 17;
    let mut market = SpotFeeMarketConfig {
        scale: 1.0,
        ..Default::default()
    };
    market.groups.insert(
        7,
        SpotFeeGroupRow {
            multiplier: 1.0,
            target: SpotFeeGroupTarget::Active {
                tag: 2,
                destination: dest,
            },
        },
    );
    let mut sink = RecordingSpotFeeOverflows::default();
    let res = market.quote_spot_group_preview(&tracker, 7, 1, 10_000_000, [0x11; 20], 1, &mut sink);
    assert_eq!(res, Err(SpotGroupFeeError::Rejected(17)));
}
