//! Pure-Rust differential cross-check of EVERY `#115`-emulated per-user fee rate selection
//! triplet vector (`0x2beafb0`, `0x54c2af0`, `0x54c4510` — `3 × 6,680 B = 20,040 B`) from
//! `research/work-items/RE-004-i3913-per-user-fee-rate-triplets-emulation-115/vectors.jsonl`
//! against `node115_fees::rate_selection_triplets`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::path::PathBuf;

use node115_assets::qtys::OverflowKind;
use node115_fees::daily_trial::DailyRecord;
use node115_fees::rate_selection_triplets::{
    FeeSelectionContext, FeeSelectionRequest, PackedNaiveDate, PerpDexVolumes,
    RecordingTripletOverflows, TripletOverflowSite, TripletSelectionError,
};
use node115_fees::selection::stake::StakeLink;
use node115_fees::selection::{FeeState, MmRow, StakeRow, VipRow};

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
    fn as_u32(&self) -> u32 {
        u32::try_from(self.as_u64()).unwrap()
    }
    fn as_u16(&self) -> u16 {
        u16::try_from(self.as_u64()).unwrap()
    }
    fn as_u8(&self) -> u8 {
        u8::try_from(self.as_u64()).unwrap()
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

fn parse_trial(j: &Json) -> Option<(NonZeroU32, [f64; 8])> {
    if j.is_null() {
        return None;
    }
    let end = NonZeroU32::new(j.field("end").as_u32()).expect("nonzero trial end");
    let ws = j.field("words").arr();
    assert_eq!(ws.len(), 8);
    let mut arr = [0.0_f64; 8];
    for (slot, item) in arr.iter_mut().zip(ws) {
        *slot = parse_f64_hex(item.str());
    }
    Some((end, arr))
}

fn parse_volume_map(j: &Json) -> BTreeMap<[u8; 20], BTreeMap<u32, (u64, u64)>> {
    let mut out = BTreeMap::new();
    for (addr_s, days_j) in j.obj() {
        let mut days = BTreeMap::new();
        for (day_s, pair_j) in days_j.obj() {
            let p = pair_j.arr();
            days.insert(
                day_s.parse::<u32>().unwrap(),
                (p[0].as_u64(), p[1].as_u64()),
            );
        }
        out.insert(parse_addr(addr_s), days);
    }
    out
}

fn parse_context(j: &Json) -> FeeSelectionContext {
    let vip_rows = j
        .field("vip_rows")
        .arr()
        .iter()
        .map(|row| VipRow {
            rates: parse_rates(row.field("rates")),
            ntl_cutoff: row.field("ntl_cutoff").as_u64(),
            staking_keep_frac_for_referrer: parse_f64_hex(
                row.field("staking_keep_frac_for_referrer").str(),
            ),
        })
        .collect();
    let mm_rows = j
        .field("mm_rows")
        .arr()
        .iter()
        .map(|row| MmRow {
            maker_fraction_cutoff: parse_f64_hex(row.field("maker_fraction_cutoff").str()),
            add: parse_f64_hex(row.field("add").str()),
        })
        .collect();
    let stake_rows = j
        .field("stake_rows")
        .arr()
        .iter()
        .map(|row| StakeRow {
            bps_of_max_supply_staked: parse_f64_hex(row.field("bps_of_max_supply_staked").str()),
            discount: parse_f64_hex(row.field("discount").str()),
        })
        .collect();
    let mut fee_states = BTreeMap::new();
    for (addr_s, st_j) in j.field("fee_states").obj() {
        if st_j.is_null() {
            continue;
        }
        fee_states.insert(
            parse_addr(addr_s),
            FeeState {
                rates: parse_rates(st_j.field("rates")),
                level: parse_f64_hex(st_j.field("level").str()),
                trial: parse_trial(st_j.field("trial")),
                factor: parse_f64_hex(st_j.field("factor").str()),
            },
        );
    }
    let excluded_index: BTreeSet<[u8; 20]> = j
        .field("excluded_index")
        .arr()
        .iter()
        .map(|s| parse_addr(s.str()))
        .collect();
    let mut sub_accounts = BTreeMap::new();
    for (master_s, list_j) in j.field("sub_accounts").obj() {
        sub_accounts.insert(
            parse_addr(master_s),
            list_j.arr().iter().map(|s| parse_addr(s.str())).collect(),
        );
    }
    let spot_volumes = parse_volume_map(j.field("spot_volumes"));
    let perp_dexes = j
        .field("perp_dexes")
        .arr()
        .iter()
        .map(|dex| PerpDexVolumes {
            dex_word: dex.field("dex_word").as_u64(),
            users: parse_volume_map(dex.field("users")),
        })
        .collect();
    let mut stake_links = BTreeMap::new();
    for (addr_s, v) in j.field("stake_links").obj() {
        let link = match v.field("tag").as_u8() {
            0 => StakeLink::Own,
            1 => StakeLink::Linked(parse_addr(v.field("address").str())),
            2 => StakeLink::Excluded,
            other => panic!("unexpected stake_link tag {other}"),
        };
        stake_links.insert(parse_addr(addr_s), link);
    }
    let delegated_stakes = j
        .field("delegated_stakes")
        .obj()
        .iter()
        .map(|(k, v)| (parse_addr(k), v.as_u64()))
        .collect();
    let free_stakes = j
        .field("free_stakes")
        .obj()
        .iter()
        .map(|(k, v)| (parse_addr(k), v.as_u64()))
        .collect();
    let mut stake_requirements = BTreeMap::new();
    for (addr_s, entry) in j.field("stake_requirements").obj() {
        let res = if let Some(err) = entry.obj().get("err") {
            Err(err.as_u16())
        } else {
            Ok(entry.field("ok").arr().iter().map(Json::as_u64).collect())
        };
        stake_requirements.insert(parse_addr(addr_s), res);
    }
    FeeSelectionContext {
        exchange_mode: j.field("exchange_mode").as_u8(),
        window_today: j.field("window_today").as_u32(),
        weigh_spot_volume_double: j.field("weigh_spot_volume_double").bool(),
        base_rates: parse_rates(j.field("base_rates")),
        vip_rows,
        mm_rows,
        stake_rows,
        fee_states,
        excluded_index,
        sub_accounts,
        spot_volumes,
        perp_dexes,
        stake_links,
        delegated_stakes,
        free_stakes,
        stake_requirements,
    }
}

fn parse_request(j: &Json) -> FeeSelectionRequest {
    FeeSelectionRequest {
        user: parse_addr(j.field("user").str()),
        trial_today: j.field("trial_today").as_u32(),
        exchange_lane0: j.field("exchange_lane0").as_u64(),
        supply: if j.field("supply").is_null() {
            None
        } else {
            Some(j.field("supply").as_u64())
        },
    }
}

fn parse_expected_reports(j: &Json) -> Vec<(TripletOverflowSite, OverflowKind)> {
    j.arr()
        .iter()
        .map(|s| match s.str() {
            "VolumeSum" => (TripletOverflowSite::VolumeSum, OverflowKind::UnsignedAdd),
            "VipTotalVolume" => (
                TripletOverflowSite::VipTotalVolume,
                OverflowKind::UnsignedAdd,
            ),
            "StakeRequirementSum" => (
                TripletOverflowSite::StakeRequirementSum,
                OverflowKind::UnsignedAdd,
            ),
            other => panic!("unknown report site {other}"),
        })
        .collect()
}

fn assert_record_bits_eq(got: &DailyRecord, want: &Json, case_id: &str, idx: usize) {
    assert_eq!(got.tag, want.field("tag").as_u8(), "{case_id}[{idx}] tag");
    assert_eq!(got.day, want.field("day").as_u32(), "{case_id}[{idx}] day");
    assert_eq!(
        got.user,
        parse_addr(want.field("user").str()),
        "{case_id}[{idx}] user"
    );
    let want_rates = parse_rates(want.field("rates"));
    for (lane, (&got_r, &want_r)) in got.state.rates.iter().zip(&want_rates).enumerate() {
        assert_eq!(
            got_r.to_bits(),
            want_r.to_bits(),
            "{case_id}[{idx}] rate[{lane}] bits mismatch"
        );
    }
    assert_eq!(
        got.state.level.to_bits(),
        parse_f64_hex(want.field("level").str()).to_bits(),
        "{case_id}[{idx}] level bits mismatch"
    );
    assert_eq!(
        got.state.factor.to_bits(),
        parse_f64_hex(want.field("factor").str()).to_bits(),
        "{case_id}[{idx}] factor bits mismatch"
    );
    let want_trial = parse_trial(want.field("trial"));
    match (got.state.trial, want_trial) {
        (None, None) => {}
        (Some((g_end, g_words)), Some((w_end, w_words))) => {
            assert_eq!(g_end, w_end, "{case_id}[{idx}] trial end");
            for (k, (&g_w, &w_w)) in g_words.iter().zip(&w_words).enumerate() {
                assert_eq!(
                    g_w.to_bits(),
                    w_w.to_bits(),
                    "{case_id}[{idx}] trial word[{k}] bits mismatch"
                );
            }
        }
        (g, w) => panic!("{case_id}[{idx}] trial presence mismatch: got {g:?}, want {w:?}"),
    }
}

fn vectors_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../research/work-items/RE-004-i3913-per-user-fee-rate-triplets-emulation-115/vectors.jsonl",
    )
}

#[test]
fn emulated_115_fee_rate_triplets_vectors_match_rust_bit_for_bit() {
    let raw = std::fs::read_to_string(vectors_path()).expect("read vectors.jsonl");
    let mut count = 0usize;
    let mut ok_count = 0usize;
    let mut diverge_count = 0usize;

    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        count += 1;
        let row = Parser::new(line).parse_value();
        let case = row.field("case");
        let expected = row.field("expected");
        let id = case.field("id").str();
        let ctx = parse_context(case.field("context"));
        let req = parse_request(case.field("request"));
        let expected_reports = parse_expected_reports(expected.field("reports"));
        let status = expected.field("status").str();
        let mut sink = RecordingTripletOverflows::default();

        let res = ctx.select_user_fee_records(&req, &mut sink);
        if status == "diverge" {
            diverge_count += 1;
            assert_eq!(expected.field("diverge_kind").str(), "date_overflow");
            assert_eq!(res, Err(TripletSelectionError::DateOverflow), "case {id}");
            assert_eq!(sink.0, expected_reports, "reports mismatch on {id}");
        } else {
            ok_count += 1;
            assert_eq!(status, "ok", "case {id}");
            let got = res.unwrap_or_else(|e| panic!("unexpected error on {id}: {e:?}"));
            let want_recs = expected.field("records").arr();
            assert_eq!(got.len(), want_recs.len(), "record count mismatch on {id}");
            for (i, (g, w)) in got.iter().zip(want_recs).enumerate() {
                assert_record_bits_eq(g, w, id, i);
            }
            assert_eq!(sink.0, expected_reports, "reports mismatch on {id}");
        }
    }

    assert_eq!(
        count, 44,
        "expected exactly 44 emulated vectors, got {count}"
    );
    assert_eq!(ok_count, 43, "expected 43 ok vectors, got {ok_count}");
    assert_eq!(
        diverge_count, 1,
        "expected 1 diverge vector, got {diverge_count}"
    );
}

#[test]
fn packed_naive_date_matches_115_leap_and_year_boundaries() {
    let d_2025_01_01 = PackedNaiveDate::from_year_ordinal(2025, 1).unwrap();
    assert_eq!(d_2025_01_01.0, 0x00fd_2019);
    let d_2024_12_31 = d_2025_01_01.checked_sub_days(1).unwrap();
    assert_eq!(d_2024_12_31.0, 0x00fd_16e6);
    assert_eq!(d_2024_12_31.year(), 2024);
    assert_eq!(d_2024_12_31.ordinal(), 366);
    let d_2024_12_22 = d_2025_01_01.checked_sub_days(10).unwrap();
    assert_eq!(d_2024_12_22.0, 0x00fd_1656);
    let d_min = PackedNaiveDate::from_year_ordinal(-262_143, 1).unwrap();
    assert_eq!(d_min.checked_sub_days(1), None);
}
